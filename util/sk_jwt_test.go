package util

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/ssh"
)

// The whole sk-* JWT design rests on one fact: SKSignInput reproduces, byte
// for byte, the block OpenSSH makes a security key sign. The check below is
// against golang.org/x/crypto's own security-key verifier, which implements
// the OpenSSH byte format: if this passes, signatures made the way the sshoq
// client describes them are the same signatures a real chip makes.

func skECDSAPublicKeyBlob(t *testing.T, priv *ecdsa.PrivateKey, app string) ssh.PublicKey {
	t.Helper()
	blob := ssh.Marshal(struct {
		Name        string
		Curve       string
		KeyBytes    []byte
		Application string
	}{ssh.KeyAlgoSKECDSA256, "nistp256", elliptic.Marshal(elliptic.P256(), priv.X, priv.Y), app})
	pub, err := ssh.ParsePublicKey(blob)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestSKSignInputMatchesOpenSSHVerification(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := skECDSAPublicKeyBlob(t, priv, "ssh:")
	auth := SKAuthData{Flags: 0x01, Counter: 99}
	message := []byte("header.payload")

	digest := sha256.Sum256(SKSignInput("ssh:", message, auth))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := &ssh.Signature{
		Format: ssh.KeyAlgoSKECDSA256,
		Blob:   ssh.Marshal(struct{ R, S *big.Int }{r, s}),
		Rest: ssh.Marshal(struct {
			Flags   byte
			Counter uint32
		}{auth.Flags, auth.Counter}),
	}
	if err := pub.Verify(message, sig); err != nil {
		t.Fatalf("x/crypto (OpenSSH format) refused the block we reconstruct: %s", err)
	}

	// and the same through the sshoq JWS method, with the signature field
	// carrying R||S||flags||counter
	jwsSig := make([]byte, 0, 69)
	rs := ssh.Marshal(struct{ R, S *big.Int }{r, s})
	core, rest, err := SSHECDSASignatureToJWSSplit(rs)
	if err != nil {
		t.Fatal(err)
	}
	if len(rest) != 0 {
		t.Fatalf("an MPI pair should have no tail here, got %d bytes", len(rest))
	}
	jwsSig = append(jwsSig, core...)
	jwsSig = append(jwsSig, auth.Flags)
	jwsSig = append(jwsSig, byte(auth.Counter>>24), byte(auth.Counter>>16), byte(auth.Counter>>8), byte(auth.Counter))
	method := jwt.GetSigningMethod(AlgSKECDSA256)
	if method == nil {
		t.Fatal("the security-key algorithm is not registered")
	}
	if err := method.Verify(string(message), jwsSig, SKVerifyKey{Pub: priv.Public(), Application: "ssh:"}); err != nil {
		t.Fatalf("the %s method refused a matching signature: %s", AlgSKECDSA256, err)
	}

	// wrong application: the block the key signed binds it, verification must
	// not be negotiable
	if err := method.Verify(string(message), jwsSig, SKVerifyKey{Pub: priv.Public(), Application: "webauthn:"}); err == nil {
		t.Error("a signature bound to ssh: verified against another application")
	}
}

func TestSKSigningMethodsRefuseMalformedSignatures(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := SKVerifyKey{Pub: priv.Public(), Application: "ssh:"}
	method := jwt.GetSigningMethod(AlgSKECDSA256)

	if err := method.Verify("a.b", make([]byte, 64), key); err == nil || !strings.Contains(err.Error(), "69") {
		t.Errorf("a signature without the authenticator fields should name the size it wants, got: %v", err)
	}
	noPresence := append(make([]byte, 64), 0x00, 0, 0, 0, 1)
	if err := method.Verify("a.b", noPresence, key); !errors.Is(err, ErrSKMissingUserPresence) {
		t.Errorf("a signature without user presence should be refused as such, got: %v", err)
	}
	if err := method.Verify("a.b", make([]byte, 69), ed25519.PublicKey{}); err == nil {
		t.Error("a security-key method should refuse a key it cannot use")
	}

	_, err = method.Sign("a.b", key)
	if err == nil || !strings.Contains(err.Error(), "security key") {
		t.Errorf("Sign must point at the hardware, got: %v", err)
	}
}

func TestSKApplicationReadsTheBindingString(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, app := range []string{"ssh:", "webauthn:https://example.org/"} {
		pub := skECDSAPublicKeyBlob(t, priv, app)
		got, err := SKApplication(pub)
		if err != nil {
			t.Fatal(err)
		}
		if got != app {
			t.Errorf("application: got %q, want %q", got, app)
		}
	}
	plain, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SKApplication(plain); err == nil {
		t.Error("a plain key has no application binding, it must be refused")
	}
}
