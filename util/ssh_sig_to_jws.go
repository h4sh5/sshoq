package util

import (
	"crypto/rsa"
	"encoding/binary"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// Translating SSH signatures into JWS signatures.
//
// The SSH agent hands over signatures in SSH wire format, while the JWT the
// client builds carries the JWS signature form for its algorithm. For Ed25519
// the two agree (raw 64 bytes), but not for the others:
//
//   - SSH ECDSA signatures are MPI(r) MPI(s): each integer is a 4-byte
//     big-endian length followed by its *signed* big-endian value, which may
//     carry a leading zero byte. JWS ES256 wants exactly 32+32 unsigned bytes.
//   - SSH RSA signatures are a single MPI of the padded digest; JWS RS256
//     wants the unsigned big-endian integer left-padded to the modulus size.
//
// Getting this wrong is not cosmetic: the server runs rsa.VerifyPKCS1v15 /
// ecdsa.Verify on the bytes as they come out of the JWT, so a stray MPI header
// is a plain signature failure.

// readSSHMPI peels one SSH multi-precision integer off the front of b.
func readSSHMPI(b []byte) ([]byte, []byte, error) {
	if len(b) < 4 {
		return nil, nil, fmt.Errorf("truncated SSH MPI: %d bytes left, need a 4-byte length", len(b))
	}
	length := binary.BigEndian.Uint32(b)
	if uint64(length) > uint64(len(b)-4) {
		return nil, nil, fmt.Errorf("SSH MPI claims %d bytes, only %d available", length, len(b)-4)
	}
	return b[4 : 4+length], b[4+length:], nil
}

// mptoInt normalises an SSH MPI payload to an unsigned big-endian integer by
// dropping the sign-extension zero OpenSSH prepends when the high bit is set.
func mptoInt(b []byte) []byte {
	for len(b) > 1 && b[0] == 0 {
		b = b[1:]
	}
	if len(b) == 1 && b[0] == 0 {
		return b
	}
	return b
}

// SSHECDSASignatureToJWS converts an SSH ECDSA signature blob, MPI(r)||MPI(s),
// into the fixed-width R||S form JWS ES256 uses.
func SSHECDSASignatureToJWS(blob []byte) ([]byte, error) {
	jws, _, err := SSHECDSASignatureToJWSSplit(blob)
	return jws, err
}

// SSHECDSASignatureToJWSSplit does the same but hands back whatever trailed
// the two MPIs instead of dropping it: security-key agents put the user-
// presence flags and the signature counter there (or, for agents that do not
// split them out, they must be recovered to be appended to the JWS, see
// sk_jwt.go).
func SSHECDSASignatureToJWSSplit(blob []byte) ([]byte, []byte, error) {
	rMPI, rest, err := readSSHMPI(blob)
	if err != nil {
		return nil, nil, fmt.Errorf("reading r of the ECDSA signature: %w", err)
	}
	sMPI, rest, err := readSSHMPI(rest)
	if err != nil {
		return nil, nil, fmt.Errorf("reading s of the ECDSA signature: %w", err)
	}
	// rest may hold the security-key trailing fields (flags byte and counter
	// of an sk-ecdsa signature): the plain ES256 path drops them, the
	// security-key path picks them back up (see sk_jwt.go)
	const width = 32 // ES256 is P-256 only
	r, s := mptoInt(rMPI), mptoInt(sMPI)
	if len(r) > width || len(s) > width {
		return nil, nil, fmt.Errorf("ECDSA signature does not fit ES256 (r %d bytes, s %d bytes, max %d)", len(r), len(s), width)
	}
	jws := make([]byte, 2*width)
	copy(jws[width-len(r):width], r)
	copy(jws[2*width-len(s):], s)
	return jws, rest, nil
}

// SSHSKEd25519SignatureSplit extracts the raw 64-byte signature from the blob
// an agent reports for an sk-ssh-ed25519 key, plus whatever trails it (the
// flags byte and counter of a security-key signature). The SSH wire puts the
// signature in a string, so the blob is normally its 4-byte length and the
// 64 bytes; agents that hand over the raw bytes are accepted too.
func SSHSKEd25519SignatureSplit(blob []byte) (sig64 []byte, rest []byte, err error) {
	if len(blob) == 64 {
		return blob, nil, nil
	}
	var w struct {
		Signature []byte `ssh:"rest"`
	}
	if err := unmarshalSSHString(blob, &w.Signature); err != nil {
		return nil, nil, fmt.Errorf("not an ed25519 signature blob (%d bytes): %w", len(blob), err)
	}
	if len(w.Signature) != 64 {
		return nil, nil, fmt.Errorf("ed25519 signature is %d bytes, want 64", len(w.Signature))
	}
	consumed := 4 + len(w.Signature)
	return w.Signature, blob[consumed:], nil
}

// unmarshalSSHString reads one SSH string (4-byte length plus payload).
func unmarshalSSHString(b []byte, out *[]byte) error {
	if len(b) < 4 {
		return fmt.Errorf("truncated SSH string: %d bytes, need a 4-byte length", len(b))
	}
	length := binary.BigEndian.Uint32(b)
	if uint64(length) > uint64(len(b)-4) {
		return fmt.Errorf("SSH string claims %d bytes, only %d available", length, len(b)-4)
	}
	*out = b[4 : 4+length]
	return nil
}

// SSHRSASignatureToJWS converts an SSH RSA signature blob (a single MPI) into
// the unsigned big-endian integer of modulusSize bytes that JWS RS256 uses.
func SSHRSASignatureToJWS(blob []byte, modulusSize int) ([]byte, error) {
	sMPI, rest, err := readSSHMPI(blob)
	if err != nil {
		return nil, fmt.Errorf("reading the RSA signature: %w", err)
	}
	if len(rest) > 0 {
		return nil, fmt.Errorf("%d unexpected bytes after the RSA signature MPI", len(rest))
	}
	s := mptoInt(sMPI)
	if len(s) > modulusSize {
		return nil, fmt.Errorf("RSA signature is %d bytes, wider than the %d-byte modulus", len(s), modulusSize)
	}
	jws := make([]byte, modulusSize)
	copy(jws[modulusSize-len(s):], s)
	return jws, nil
}

// SSHRSASignatureSize returns the byte size of signatures made by this public
// key, that is the modulus size. It accepts anything carrying the crypto
// public key, which covers ssh-rsa as well as sk- variants.
func SSHRSASignatureSize(key ssh.PublicKey) (int, error) {
	cryptoKey, ok := key.(ssh.CryptoPublicKey)
	if !ok {
		return 0, fmt.Errorf("cannot obtain the crypto public key from a %s key", key.Type())
	}
	rsaKey, ok := cryptoKey.CryptoPublicKey().(*rsa.PublicKey)
	if !ok {
		return 0, fmt.Errorf("expected an RSA public key for an %s signature, got %T", key.Type(), cryptoKey.CryptoPublicKey())
	}
	return rsaKey.Size(), nil
}
