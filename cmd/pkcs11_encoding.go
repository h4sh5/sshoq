package cmd

import (
	"encoding/asn1"
	"encoding/binary"
	"errors"
)

// Encoding helpers shared by the PKCS#11 signer (pkcs11_signer.go, built with
// -tags pkcs11). They live here, without the build tag, because they are pure
// translations between PKCS#11 and Go spellings of key material and digests:
// keeping them tag-free lets the default test suite check them too.

// adjustDigestLength fits a hash to the size of the curve order: the leftmost
// bytes are kept when the hash is longer, the value is left-padded with zeros
// when shorter (FIPS 186-4 6.4). CKM_ECDSA requires exactly that from the
// digest it is handed.
func adjustDigestLength(digest []byte, size int) []byte {
	if len(digest) == size {
		return digest
	}
	if len(digest) > size {
		return digest[:size]
	}
	padded := make([]byte, size)
	copy(padded[size-len(digest):], digest)
	return padded
}

// ecPointFromAttribute extracts the curve point from a CKA_EC_POINT value:
// tokens either store the uncompressed point directly or wrap it in a DER OCTET
// STRING (tpm2-pkcs11 does), so both spellings are accepted.
func ecPointFromAttribute(raw []byte) ([]byte, error) {
	if len(raw) > 0 && raw[0] == 0x04 {
		// could be the raw uncompressed point, or a DER OCTET STRING which also
		// starts with its tag 0x04: try the DER reading first, it only succeeds
		// when the whole buffer is a well-formed enveloped value and the
		// content itself is an uncompressed point
		var content []byte
		if _, err := asn1.Unmarshal(raw, &content); err == nil && len(content) > 0 && content[0] == 0x04 {
			return content, nil
		}
		return raw, nil
	}
	return nil, errors.New("the EC point on the token is not an uncompressed point")
}

// decodeUint reads a PKCS#11 CK_ULONG attribute value, which the bindings hand
// over as a little-endian byte slice of 4 or 8 bytes.
func decodeUint(b []byte) uint {
	switch {
	case len(b) == 8:
		return uint(binary.LittleEndian.Uint64(b))
	case len(b) >= 4:
		return uint(binary.LittleEndian.Uint32(b))
	default:
		return 0
	}
}
