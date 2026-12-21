package client_pubkey_authentication

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestSSHECDSASignatureToJWS(t *testing.T) {
	// an SSH ECDSA signature: MPI(r) MPI(s), OpenSSH prepends a zero byte to
	// an integer whose high bit is set, which the JWS form must not carry
	r := []byte{0x81, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
		0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
		0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20}
	s := []byte{0x7f, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
		0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
		0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f}
	var blob []byte
	blob = append(blob, binary.BigEndian.AppendUint32(nil, uint32(len(r)+1))...)
	blob = append(blob, 0x00) // the sign-extension byte of r
	blob = append(blob, r...)
	blob = append(blob, binary.BigEndian.AppendUint32(nil, uint32(len(s)))...)
	blob = append(blob, s...)

	jws, err := sshECDSASignatureToJWS(blob)
	if err != nil {
		t.Fatal(err)
	}
	if len(jws) != 64 {
		t.Fatalf("JWS signature is %d bytes, ES256 wants 64", len(jws))
	}
	if !bytes.Equal(jws[:32], r) {
		t.Errorf("r not left-aligned in the JWS signature: %x", jws[:32])
	}
	if !bytes.Equal(jws[32+1:], s) || jws[32] != 0 {
		t.Errorf("s not right-aligned in the JWS signature: %x", jws[32:])
	}
}

func TestSSHECDSASignatureToJWSRejectsGarbage(t *testing.T) {
	for _, bad := range []string{"", "x", "short", "0123", "\x00\x00\x00\xffrest"} {
		if _, err := sshECDSASignatureToJWS([]byte(bad)); err == nil {
			t.Errorf("truncated/garbled blob %q accepted", bad)
		}
	}
	// P-384 signatures do not fit ES256 and must not be silently truncated
	wide := binary.BigEndian.AppendUint32(nil, 48)
	wide = append(wide, bytes.Repeat([]byte{0xa5}, 48)...)
	wide = append(wide, binary.BigEndian.AppendUint32(nil, 48)...)
	wide = append(wide, bytes.Repeat([]byte{0xa5}, 48)...)
	if _, err := sshECDSASignatureToJWS(wide); err == nil {
		t.Error("a 48-byte r (P-384) must be refused for ES256")
	}
}

func TestSSARSASignatureToJWS(t *testing.T) {
	// MPI of a signature that is one byte short of the modulus, with the
	// sign-extension zero OpenSSH adds
	s := append([]byte{0x00, 0xa1}, bytes.Repeat([]byte{0xbb}, 254)...)
	var blob []byte
	blob = append(blob, binary.BigEndian.AppendUint32(nil, uint32(len(s)))...)
	blob = append(blob, s...)
	jws, err := sshRSASignatureToJWS(blob, 256)
	if err != nil {
		t.Fatal(err)
	}
	if len(jws) != 256 {
		t.Fatalf("JWS signature is %d bytes, want the 256-byte modulus width", len(jws))
	}
	if !bytes.Equal(jws[1:], s[1:]) || jws[0] != 0 {
		t.Errorf("signature not left-padded to the modulus width: %x...", jws[:4])
	}
	if _, err := sshRSASignatureToJWS(append([]byte{}, blob...), 128); err == nil {
		t.Error("a 2048-bit signature must be refused for a 1024-bit modulus")
	}
}

func TestNewAgentSigningMethodRejectsUnknownTypes(t *testing.T) {
	_, err := NewAgentSigningMethod(nil, &fakePublicKey{typ: "ssh-dss"})
	if err == nil || !strings.Contains(err.Error(), "ssh-dss") {
		t.Errorf("the error should name the rejected type, got: %v", err)
	}
}
