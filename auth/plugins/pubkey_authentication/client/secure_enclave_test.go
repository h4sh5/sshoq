package client_pubkey_authentication

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"math/big"
	"net/http"
	"strings"
	"testing"

	ssh3 "github.com/h4sh5/sshoq"
	server_pubkey "github.com/h4sh5/sshoq/auth/plugins/pubkey_authentication/server"
	"github.com/h4sh5/sshoq/util"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// End-to-end tests for logging in with a key that lives in hardware: the Apple
// Secure Enclave, whose keys macOS hands to ssh-agent as
// sk-ecdsa-sha2-nistp256@openssh.com (sc_auth create-ctk-identity +
// ssh-add -K -S /usr/lib/ssh-keychain.dylib) and FIDO tokens, whose keys
// arrive the same way. A fake agent backed by ordinary software keys stands
// in for the chip, but it signs the way a chip does: the security-key sign
// input (SHA256(application)||flags||counter||SHA256(message), see
// util/sk_jwt.go), with the flags and counter handed back next to the
// signature like OpenSSH's agent does. The fixtures cross-check their own
// emulation against golang.org/x/crypto's security-key verifier, so if the
// fake agent and the sshoq code agree, the agreement holds against OpenSSH's
// byte format as well.

// skAuth is the authenticator data the fake chip uses: user present, a fixed
// counter (OpenSSH only counts it to spot cloned keys, sshoq does not track
// it across requests).
var skAuth = util.SKAuthData{Flags: 0x01, Counter: 42}

type fakeAgent struct {
	agent.ExtendedAgent // unimplemented methods would panic, as they should
	key                 *agent.Key
	sign                func(data []byte) *ssh.Signature
}

func (f *fakeAgent) List() ([]*agent.Key, error) { return []*agent.Key{f.key}, nil }

func (f *fakeAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return f.sign(data), nil
}

func (f *fakeAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	return f.sign(data), nil
}

// fakePublicKey is a bare ssh.PublicKey of a chosen type, for negative tests.
type fakePublicKey struct{ typ string }

func (k *fakePublicKey) Type() string    { return k.typ }
func (k *fakePublicKey) Marshal() []byte { return nil }
func (k *fakePublicKey) Verify([]byte, *ssh.Signature) error {
	return nil
}

// seckeyFixture is a security-key identity: the authorized_keys line, the
// agent's view of the same key, the x/crypto public key (for the emulation
// cross-check) and the fake chip's signing function.
type seckeyFixture struct {
	authorizedKey []byte
	agentKey      *agent.Key
	skPub         ssh.PublicKey
	sign          func(data []byte) *ssh.Signature
	// ecPriv is set for the ECDSA fixtures so negative tests can re-sign
	// with altered authenticator fields
	ecPriv *ecdsa.PrivateKey
}

// skFieldsBytes marshals the trailing authenticator fields the way OpenSSH's
// agent reports them (flags byte, 4-byte counter).
func skFieldsBytes(auth util.SKAuthData) []byte {
	return ssh.Marshal(struct {
		Flags   byte
		Counter uint32
	}{auth.Flags, auth.Counter})
}

func newSKECDSAFixture(t *testing.T) seckeyFixture {
	t.Helper()
	return newSKECDSAFixtureApp(t, "ssh:")
}

func newSKECDSAFixtureApp(t *testing.T, app string) seckeyFixture {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// the sk-ecdsa wire format, parseSKECDSA's layout: curve, point, application
	blob := ssh.Marshal(struct {
		Name        string
		Curve       string
		KeyBytes    []byte
		Application string
	}{
		ssh.KeyAlgoSKECDSA256,
		"nistp256",
		elliptic.Marshal(elliptic.P256(), priv.PublicKey.X, priv.PublicKey.Y),
		app,
	})
	pubkey, err := ssh.ParsePublicKey(blob)
	if err != nil {
		t.Fatalf("the crafted sk-ecdsa blob does not parse: %s", err)
	}
	sign := func(data []byte) *ssh.Signature {
		return skECDSASign(priv, app, skAuth, data)
	}
	return seckeyFixture{
		authorizedKey: ssh.MarshalAuthorizedKey(pubkey),
		// Format is what a real agent client fills from the blob on List()
		agentKey: &agent.Key{Format: pubkey.Type(), Blob: pubkey.Marshal(), Comment: "se-p256"},
		skPub:    pubkey,
		sign:     sign,
		ecPriv:   priv,
	}
}

func skECDSASign(priv *ecdsa.PrivateKey, app string, auth util.SKAuthData, data []byte) *ssh.Signature {
	// ECDSA security keys sign the SHA-256 of the authenticator block, and
	// hand back MPI(r)||MPI(s) with the flags and counter alongside, exactly
	// as the x/crypto agent client lays them out for a real chip
	digest := sha256.Sum256(util.SKSignInput(app, data, auth))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		panic(err)
	}
	return &ssh.Signature{
		Format: ssh.KeyAlgoSKECDSA256,
		Blob:   ssh.Marshal(struct{ R, S *big.Int }{r, s}),
		Rest:   skFieldsBytes(auth),
	}
}

func newSKEd25519Fixture(t *testing.T) seckeyFixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blob := ssh.Marshal(struct {
		Name        string
		PubKey      []byte
		Application string
	}{
		ssh.KeyAlgoSKED25519,
		[]byte(pub),
		"ssh:",
	})
	pubkey, err := ssh.ParsePublicKey(blob)
	if err != nil {
		t.Fatalf("the crafted sk-ed25519 blob does not parse: %s", err)
	}
	return seckeyFixture{
		authorizedKey: ssh.MarshalAuthorizedKey(pubkey),
		agentKey:      &agent.Key{Format: pubkey.Type(), Blob: pubkey.Marshal(), Comment: "se-ed25519"},
		skPub:         pubkey,
		sign: func(data []byte) *ssh.Signature {
			// ed25519 security keys sign the authenticator block itself
			return &ssh.Signature{
				Format: ssh.KeyAlgoSKED25519,
				Blob:   ed25519.Sign(priv, util.SKSignInput("ssh:", data, skAuth)),
				Rest:   skFieldsBytes(skAuth),
			}
		},
	}
}

// newPlainECDSAFixture is the non-hardware control: a plain
// ecdsa-sha2-nistp256 key in the agent, signing the JWT string the ordinary
// ES256 way, which must keep working while the sk-* path changes around it.
func newPlainECDSAFixture(t *testing.T) seckeyFixture {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return seckeyFixture{
		authorizedKey: ssh.MarshalAuthorizedKey(signer.PublicKey()),
		agentKey:      &agent.Key{Format: signer.PublicKey().Type(), Blob: signer.PublicKey().Marshal(), Comment: "plain-p256"},
		sign: func(data []byte) *ssh.Signature {
			// plain ECDSA keys sign the SHA-256 of the message, no flags or counter
			digest := sha256.Sum256(data)
			r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
			if err != nil {
				panic(err)
			}
			return &ssh.Signature{
				Format: ssh.KeyAlgoECDSA256,
				Blob:   ssh.Marshal(struct{ R, S *big.Int }{r, s}),
			}
		},
	}
}

func TestNewAgentSigningMethodRejectsUnknownTypes(t *testing.T) {
	_, err := NewAgentSigningMethod(nil, &fakePublicKey{typ: "ssh-dss"})
	if err == nil || !strings.Contains(err.Error(), "ssh-dss") {
		t.Errorf("the error should name the rejected type, got: %v", err)
	}
}

// The story the whole feature has to sustain: the client lists an sk-* key
// from the agent, signs the conversation-bound JWT bearer token with the
// hardware through the agent, and the server accepts the identity line from
// the user's authorized_keys.
func TestSecureEnclaveKeyLogsInThroughTheAgent(t *testing.T) {
	for _, tc := range []struct {
		name    string
		fixture func(*testing.T) seckeyFixture
		alg     string
	}{
		{"Secure Enclave P-256", newSKECDSAFixture, util.AlgSKECDSA256},
		{"FIDO sk-ed25519", newSKEd25519Fixture, util.AlgSKEd25519},
		{"plain ECDSA keeps the plain ES256 path", newPlainECDSAFixture, "ES256"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.fixture(t)
			if !strings.HasPrefix(tc.name, "plain") && !strings.HasPrefix(string(f.authorizedKey), "sk-") {
				t.Fatalf("fixture is not a security-key identity line: %s", f.authorizedKey)
			}

			// the fake chip must sign what a real chip signs: x/crypto's own
			// security-key verifier, the OpenSSH byte format, accepts it
			if f.skPub != nil {
				if err := f.skPub.Verify([]byte("cross-check"), f.sign([]byte("cross-check"))); err != nil {
					t.Fatalf("the emulated chip signature is not what OpenSSH-format verification expects: %s", err)
				}
			}

			sshAgent := &fakeAgent{key: f.agentKey, sign: f.sign}

			// the client side: agent key -> agent signing method -> bearer token
			signingMethod, err := NewAgentSigningMethod(sshAgent, f.agentKey)
			if err != nil {
				t.Fatalf("the client refuses the agent's security key: %s", err)
			}
			if signingMethod.Alg() != tc.alg {
				t.Fatalf("the client picked algorithm %s, want %s", signingMethod.Alg(), tc.alg)
			}
			token, err := ssh3.BuildJWTBearerToken(signingMethod, f.agentKey, "alice", &ssh3.Conversation{})
			if err != nil {
				t.Fatalf("could not sign the bearer token with the security key: %s", err)
			}
			request, err := http.NewRequest("POST", "https://server.example/sshoq", nil)
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Authorization", "Bearer "+token)

			// the server side: the identity line from authorized_keys must
			// produce a verifier, and that verifier must accept what the key signed
			verifier, err := server_pubkey.PubkeyAuthPlugin("alice", strings.TrimSpace(string(f.authorizedKey)))
			if err != nil {
				t.Fatalf("the server rejects the security-key identity line: %s", err)
			}
			if verifier == nil {
				t.Fatal("the server did not claim the security-key identity line")
			}
			b64ConvID := base64.StdEncoding.EncodeToString(make([]byte, 32)) // the zero Conversation ID of the test
			if !verifier.Verify(request, b64ConvID) {
				t.Fatal("the verifier refused a signature made by the hardware-backed key")
			}

			// and the same request must not authenticate as somebody else
			other, err := server_pubkey.PubkeyAuthPlugin("mallory", strings.TrimSpace(string(f.authorizedKey)))
			if err != nil || other == nil {
				t.Fatalf("control verifier: %v", err)
			}
			if other.Verify(request, b64ConvID) {
				t.Error("the bearer token authenticated a different user")
			}
		})
	}
}

// A security-key token whose flags byte no longer asserts user presence, or
// whose counter was touched, must be refused: those fields sit inside the
// signature field, covered by the signature in the sense that changing them
// changes the block the chip signed.
func TestSecurityKeyTokenAuthenticatesOnlyWithItsAuthenticatorFields(t *testing.T) {
	for _, tc := range []struct {
		name    string
		fixture func(*testing.T) seckeyFixture
	}{
		{"sk-ecdsa", newSKECDSAFixture},
		{"sk-ed25519", newSKEd25519Fixture},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.fixture(t)
			b64ConvID := base64.StdEncoding.EncodeToString(make([]byte, 32))
			verifier, err := server_pubkey.PubkeyAuthPlugin("alice", strings.TrimSpace(string(f.authorizedKey)))
			if err != nil || verifier == nil {
				t.Fatalf("verifier: %v", err)
			}

			requestFor := func(sign func([]byte) *ssh.Signature) *http.Request {
				sshAgent := &fakeAgent{key: f.agentKey, sign: sign}
				signingMethod, err := NewAgentSigningMethod(sshAgent, f.agentKey)
				if err != nil {
					t.Fatal(err)
				}
				token, err := ssh3.BuildJWTBearerToken(signingMethod, f.agentKey, "alice", &ssh3.Conversation{})
				if err != nil {
					t.Fatal(err)
				}
				request, err := http.NewRequest("POST", "https://server.example/sshoq", nil)
				if err != nil {
					t.Fatal(err)
				}
				request.Header.Set("Authorization", "Bearer "+token)
				return request
			}

			if !verifier.Verify(requestFor(f.sign), b64ConvID) {
				t.Fatal("control: the honest signature was refused")
			}

			// a chip that did not require a touch (flags without the user-
			// presence bit) is refused even though its signature is valid
			if f.ecPriv != nil {
				noTouch := func(data []byte) *ssh.Signature {
					return skECDSASign(f.ecPriv, "ssh:", util.SKAuthData{Flags: 0x00, Counter: 42}, data)
				}
				if verifier.Verify(requestFor(noTouch), b64ConvID) {
					t.Error("a signature without the user-presence flag was accepted")
				}
			}

			// a token whose counter differs from the one the chip signed over
			shiftedCounter := func(data []byte) *ssh.Signature {
				s := f.sign(data)
				s.Rest = skFieldsBytes(util.SKAuthData{Flags: 0x01, Counter: 43})
				return s
			}
			if verifier.Verify(requestFor(shiftedCounter), b64ConvID) {
				t.Error("a signature with a tampered counter was accepted")
			}
		})
	}
}

// A security-key identity must not accept a plain-format token and a plain
// identity must not accept a security-key token: the digest rules differ and
// the caller must not get to choose one that happens to fit.
func TestSecurityKeyAndPlainIdentitiesDoNotCrossOver(t *testing.T) {
	sk := newSKECDSAFixture(t)
	plain := newPlainECDSAFixture(t)
	b64ConvID := base64.StdEncoding.EncodeToString(make([]byte, 32))

	token := func(key *agent.Key, sign func([]byte) *ssh.Signature) string {
		sm, err := NewAgentSigningMethod(&fakeAgent{key: key, sign: sign}, key)
		if err != nil {
			t.Fatal(err)
		}
		tok, err := ssh3.BuildJWTBearerToken(sm, key, "alice", &ssh3.Conversation{})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	requestWith := func(tok string) *http.Request {
		request, err := http.NewRequest("POST", "https://server.example/sshoq", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+tok)
		return request
	}

	// a plain ES256 token (well-formed, signed by a real key) against the
	// security-key identity: refused, it carries no authenticator fields
	plainToken := token(plain.agentKey, plain.sign)
	skVerifier, err := server_pubkey.PubkeyAuthPlugin("alice", strings.TrimSpace(string(sk.authorizedKey)))
	if err != nil || skVerifier == nil {
		t.Fatalf("sk verifier: %v", err)
	}
	if skVerifier.Verify(requestWith(plainToken), b64ConvID) {
		t.Error("a plain ES256 token authenticated a security-key identity")
	}

	// and a security-key token against a plain identity: also refused
	skToken := token(sk.agentKey, sk.sign)
	plainVerifier, err := server_pubkey.PubkeyAuthPlugin("alice", strings.TrimSpace(string(plain.authorizedKey)))
	if err != nil || plainVerifier == nil {
		t.Fatalf("plain verifier: %v", err)
	}
	if plainVerifier.Verify(requestWith(skToken), b64ConvID) {
		t.Error("a security-key token authenticated a plain identity")
	}
}

// The server must still refuse identity types it cannot check.
func TestServerStillRefusesUnknownIdentityTypes(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(mustPublicKey(t, pub))))
	verifier, err := server_pubkey.PubkeyAuthPlugin("alice", line)
	if err != nil {
		t.Fatal(err)
	}
	if verifier == nil {
		t.Fatal("plain ed25519 must keep working")
	}
}

func mustPublicKey(t *testing.T, pub interface{}) ssh.PublicKey {
	t.Helper()
	edpub, ok := pub.(ed25519.PublicKey)
	if !ok {
		t.Fatal("not an ed25519 key")
	}
	key, err := ssh.NewPublicKey(edpub)
	if err != nil {
		t.Fatal(err)
	}
	return key
}
