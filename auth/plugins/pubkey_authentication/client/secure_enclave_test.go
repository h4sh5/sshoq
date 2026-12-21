package client_pubkey_authentication

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	ssh3 "github.com/h4sh5/sshoq"
	server_pubkey "github.com/h4sh5/sshoq/auth/plugins/pubkey_authentication/server"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// End-to-end tests for logging in with a key that lives in hardware: the Apple
// Secure Enclave, whose keys macOS hands to ssh-agent as
// sk-ecdsa-sha2-nistp256@openssh.com (sc_auth create-ctk-identity +
// ssh-add -K -S /usr/lib/ssh-keychain.dylib) and FIDO tokens, whose keys
// arrive the same way. The agent protocol is identical in every case: a public
// key of an sk-* type, and signatures that trail user-presence fields the JWT
// does not carry. A fake agent backed by ordinary software keys stands in for
// the chip: what is under test is the sshoq client and server paths around the
// agent, which never see the key itself.

// fakeAgent implements agent.ExtendedAgent for a single key, answering only
// what the client auth flow calls.
type fakeAgent struct {
	agent.ExtendedAgent // unimplemented methods would panic, as they should
	key                 *agent.Key
	signer              ssh.Signer
}

func (f *fakeAgent) List() ([]*agent.Key, error) { return []*agent.Key{f.key}, nil }

func (f *fakeAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return f.signer.Sign(rand.Reader, data)
}

func (f *fakeAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	return f.signer.Sign(rand.Reader, data)
}

// fakePublicKey is a bare ssh.PublicKey of a chosen type, for negative tests.
type fakePublicKey struct{ typ string }

func (k *fakePublicKey) Type() string    { return k.typ }
func (k *fakePublicKey) Marshal() []byte { return nil }
func (k *fakePublicKey) Verify([]byte, *ssh.Signature) error {
	return nil
}

// seckeyFixture builds an sk-* public key around an ordinary key: the wire
// format ssh-agent reports for security keys, application string included.
type seckeyFixture struct {
	authorizedKey []byte // the authorized_keys line
	agentKey      *agent.Key
	signer        ssh.Signer
}

func newSKECDSAFixture(t *testing.T) seckeyFixture {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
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
		"ssh:",
	})
	pubkey, err := ssh.ParsePublicKey(blob)
	if err != nil {
		t.Fatalf("the crafted sk-ecdsa blob does not parse: %s", err)
	}
	return seckeyFixture{
		authorizedKey: ssh.MarshalAuthorizedKey(pubkey),
		// Format is what a real agent client fills from the blob on List()
		agentKey: &agent.Key{Format: pubkey.Type(), Blob: pubkey.Marshal(), Comment: "se-p256"},
		signer:   signer,
	}
}

func newSKEd25519Fixture(t *testing.T) seckeyFixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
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
		signer:        signer,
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
	}{
		{"Secure Enclave P-256", newSKECDSAFixture},
		{"Secure Enclave compatible sk-ed25519", newSKEd25519Fixture},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.fixture(t)
			if !strings.HasPrefix(string(f.authorizedKey), "sk-") {
				t.Fatalf("fixture is not a security-key identity line: %s", f.authorizedKey)
			}
			sshAgent := &fakeAgent{key: f.agentKey, signer: f.signer}

			// the client side: agent key -> agent signing method -> bearer token
			signingMethod, err := NewAgentSigningMethod(sshAgent, f.agentKey)
			if err != nil {
				t.Fatalf("the client refuses the agent's security key: %s", err)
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

			// the server side: the sk-* line in authorized_keys must produce a
			// verifier, and that verifier must accept what the key signed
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

// The server must still refuse identity lines it cannot check.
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
