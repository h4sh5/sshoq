package cmd

import (
	"bytes"
	"crypto/elliptic"
	"encoding/asn1"
	"testing"
)

func TestAdjustDigestLengthForCurveOrder(t *testing.T) {
	// CKM_ECDSA requires the digest at exactly the size of the curve order: a
	// longer hash is truncated to its leftmost bytes, a shorter one is padded
	// with zeros on the left (FIPS 186-4 6.4)
	digest := []byte{1, 2, 3, 4, 5, 6, 7, 8}

	if got := adjustDigestLength(digest, 8); !bytes.Equal(got, digest) {
		t.Errorf("exact size changed: %x", got)
	}
	if got := adjustDigestLength(digest, 4); !bytes.Equal(got, []byte{1, 2, 3, 4}) {
		t.Errorf("truncation kept the wrong bytes: %x", got)
	}
	if got := adjustDigestLength(digest, 12); !bytes.Equal(got, []byte{0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8}) {
		t.Errorf("padding is not left-aligned: %x", got)
	}
}

func TestECPointFromAttributeBothEncodings(t *testing.T) {
	curve := elliptic.P256()
	// the raw uncompressed point, as some tokens store it
	raw := elliptic.Marshal(curve, curve.Params().Gx, curve.Params().Gy)
	got, err := ecPointFromAttribute(raw)
	if err != nil || !bytes.Equal(got, raw) {
		t.Errorf("raw point mangled: %x, %v", got, err)
	}
	// the same point wrapped in a DER OCTET STRING, as tpm2-pkcs11 stores it
	wrapped, err := asn1.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	got, err = ecPointFromAttribute(wrapped)
	if err != nil || !bytes.Equal(got, raw) {
		t.Errorf("wrapped point not unwrapped: %x, %v", got, err)
	}
	// a point that is not uncompressed is refused
	if _, err := ecPointFromAttribute([]byte{0x02, 0x01, 0x02}); err == nil {
		t.Error("a compressed point must be rejected")
	}
}

func TestDecodeULONGAttribute(t *testing.T) {
	if got := decodeUint([]byte{0x03, 0, 0, 0, 0, 0, 0, 0}); got != 3 {
		t.Errorf("8-byte ULONG decoded as %d", got)
	}
	if got := decodeUint([]byte{0x00, 0x01}); got != 0 {
		t.Errorf("short buffer decoded as %d, want 0", got)
	}
}
