package util

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/ssh"
)

// Security-key bearer tokens: what the chip actually signs.
//
// A security key (Apple Secure Enclave, FIDO2 token) does not sign the message
// it is handed. Following OpenSSH's ssh-sk layer and the FIDO/WebAuthn
// convention it is implemented on, the key signs a fixed-shape authenticator
// data block:
//
//	SHA256(application) || flags || counter || SHA256(message)
//
// where application is the string the key is scoped to ("ssh:" for ssh keys),
// flags asserts user presence (the Touch ID / tap), and counter is the key's
// monotonically increasing signature count. An ECDSA security key signs the
// SHA-256 of that block; an ed25519 security key signs the block itself.
//
// A JWS ES256 signature is only R||S: the flags and the counter, which come
// back next to the signature from the agent, would be lost on the way to the
// server, and no one but the signer could rebuild the block. A server trying
// plain ES256 over such a signature gets a clean ecdsa.Verify failure, which
// is exactly the "crypto/ecdsa: verification error" a Secure Enclave login
// used to produce. sshoq therefore gives security-key bearer tokens their own
// signature algorithms: the JWS signature field carries
// R||S||flags||counter (69 bytes), where the signature itself covers flags
// and counter, and verification rebuilds the block the chip signed.
//
// The user-presence flag must be set: it is the property that makes these
// keys second-factor material, and a JWT route that silently dropped it
// would let a captured signature be replayed as a presence-free one. The
// counter is not tracked across requests (OpenSSH only counts it for
// cloning-detection); replay of a whole token is bounded by the short
// expiry and the conversation-bound jti, like every other sshoq token.

const (
	// AlgSKECDSA256 and AlgSKEd25519 are sshoq-registered JWS algorithms for
	// bearer tokens signed by security keys. They are not in the IANA JWT
	// table: an OpenSSH-only verifier will not know them, and a client that
	// does not carry flags and counter cannot use them.
	AlgSKECDSA256 = "sk-ES256"
	AlgSKEd25519  = "sk-EdDSA"

	// SKTrailerLen is the size of the flags byte plus the 4-byte counter the
	// signature carries on top of the raw signature.
	SKTrailerLen = 5

	skFlagUserPresence = 0x01
)

// ErrSKMissingUserPresence rejects a security-key signature whose flags byte
// does not assert that the user was present (touched the key) when it was made.
var ErrSKMissingUserPresence = errors.New("security-key signature does not assert user presence")

// SKAuthData holds the authenticator fields an security-key signature comes with.
type SKAuthData struct {
	Flags   byte
	Counter uint32
}

// SKSignInput returns the exact byte block a security key signed for this
// application, message and authenticator data (ECDSA keys hash it once more
// before signing, see the verification methods below).
func SKSignInput(application string, message []byte, auth SKAuthData) []byte {
	appDigest := sha256.Sum256([]byte(application))
	msgDigest := sha256.Sum256(message)
	in := make([]byte, 0, 32+1+4+32)
	in = append(in, appDigest[:]...)
	in = append(in, auth.Flags)
	var counter [4]byte
	binary.BigEndian.PutUint32(counter[:], auth.Counter)
	in = append(in, counter[:]...)
	in = append(in, msgDigest[:]...)
	return in
}

// SKApplication returns the application string an sk-* public key is scoped
// to, which is part of every signature that key makes. The x/crypto types
// keep it private, so it is read back from the wire format.
func SKApplication(pub ssh.PublicKey) (string, error) {
	switch pub.Type() {
	case ssh.KeyAlgoSKECDSA256:
		var w struct {
			Name        string
			Curve       string
			KeyBytes    []byte
			Application string
		}
		if err := ssh.Unmarshal(pub.Marshal(), &w); err != nil {
			return "", fmt.Errorf("cannot read the application of an %s key: %w", pub.Type(), err)
		}
		return w.Application, nil
	case ssh.KeyAlgoSKED25519:
		var w struct {
			Name        string
			KeyBytes    []byte
			Application string
		}
		if err := ssh.Unmarshal(pub.Marshal(), &w); err != nil {
			return "", fmt.Errorf("cannot read the application of an %s key: %w", pub.Type(), err)
		}
		return w.Application, nil
	default:
		return "", fmt.Errorf("%s is not a security-key type", pub.Type())
	}
}

// SKVerifyKey is the verification key the security-key signing methods expect:
// the bare cryptographic key plus the application string its signatures are
// bound to, which together rebuild the block the chip signed.
type SKVerifyKey struct {
	Pub         crypto.PublicKey
	Application string
}

// signingMethodSKECDSA verifies JWS signatures of the form
// R(32)||S(32)||flags||counter(4) over the security-key sign input, with
// P-256 and SHA-256 as ES256 does. Signing happens on the hardware through
// the SSH agent, not through this object, hence the unimplemented Sign.
type signingMethodSKECDSA struct{ name string }

func (m *signingMethodSKECDSA) Alg() string { return m.name }

func (m *signingMethodSKECDSA) Sign(signingString string, key interface{}) ([]byte, error) {
	return nil, fmt.Errorf("%s signatures are made by the security key through the SSH agent, not by this library", m.name)
}

func (m *signingMethodSKECDSA) Verify(signingString string, sig []byte, key interface{}) error {
	skKey, ok := key.(SKVerifyKey)
	if !ok {
		return fmt.Errorf("a %s token needs a util.SKVerifyKey, got %T", m.name, key)
	}
	pub, ok := skKey.Pub.(*ecdsa.PublicKey)
	if !ok {
		return fmt.Errorf("a %s token needs a P-256 key, got %T", m.name, skKey.Pub)
	}
	if len(sig) != 64+SKTrailerLen {
		return fmt.Errorf("a %s signature is %d bytes (R||S||flags||counter), got %d", m.name, 64+SKTrailerLen, len(sig))
	}
	auth := SKAuthData{Flags: sig[64], Counter: binary.BigEndian.Uint32(sig[65:])}
	if auth.Flags&skFlagUserPresence == 0 {
		return ErrSKMissingUserPresence
	}
	if pub.Curve != elliptic.P256() {
		return fmt.Errorf("a %s token needs a P-256 key, got curve %s", m.name, pub.Curve.Params().Name)
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:64])
	digest := sha256.Sum256(SKSignInput(skKey.Application, []byte(signingString), auth))
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return jwt.ErrSignatureInvalid
	}
	return nil
}

// signingMethodSKEd25519 verifies JWS signatures of the form
// sig(64)||flags||counter(4). Unlike the ECDSA one, and like ed25519 in
// general, the signature is over the sign input itself, not its hash.
type signingMethodSKEd25519 struct{ name string }

func (m *signingMethodSKEd25519) Alg() string { return m.name }

func (m *signingMethodSKEd25519) Sign(signingString string, key interface{}) ([]byte, error) {
	return nil, fmt.Errorf("%s signatures are made by the security key through the SSH agent, not by this library", m.name)
}

func (m *signingMethodSKEd25519) Verify(signingString string, sig []byte, key interface{}) error {
	skKey, ok := key.(SKVerifyKey)
	if !ok {
		return fmt.Errorf("a %s token needs a util.SKVerifyKey, got %T", m.name, key)
	}
	pub, ok := skKey.Pub.(ed25519.PublicKey)
	if !ok {
		return fmt.Errorf("a %s token needs an ed25519 key, got %T", m.name, skKey.Pub)
	}
	if len(sig) != 64+SKTrailerLen {
		return fmt.Errorf("a %s signature is %d bytes (sig||flags||counter), got %d", m.name, 64+SKTrailerLen, len(sig))
	}
	auth := SKAuthData{Flags: sig[64], Counter: binary.BigEndian.Uint32(sig[65:])}
	if auth.Flags&skFlagUserPresence == 0 {
		return ErrSKMissingUserPresence
	}
	if !ed25519.Verify(pub, SKSignInput(skKey.Application, []byte(signingString), auth), sig[:64]) {
		return jwt.ErrSignatureInvalid
	}
	return nil
}

func init() {
	jwt.RegisterSigningMethod(AlgSKECDSA256, func() jwt.SigningMethod { return &signingMethodSKECDSA{name: AlgSKECDSA256} })
	jwt.RegisterSigningMethod(AlgSKEd25519, func() jwt.SigningMethod { return &signingMethodSKEd25519{name: AlgSKEd25519} })
}
