package client_pubkey_authentication

import (
	"bytes"
	"fmt"
	"net/http"
	"os"

	"github.com/h4sh5/sshoq"
	"github.com/h4sh5/sshoq/auth"
	"github.com/h4sh5/sshoq/auth/plugins"
	"github.com/h4sh5/sshoq/client/config"
	"github.com/h4sh5/sshoq/util"
	"github.com/quic-go/quic-go/http3"
	"github.com/rs/zerolog/log"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func init() {
	plugin := auth.ClientAuthPlugin{
		PluginOptions: map[config.OptionName]config.OptionParser{PUBKEY_OPTION_NAME: &PubkeyOptionParser{}},
		PluginFunc:    pubkeyPluginFunc,
	}
	plugins.RegisterClientAuthPlugin("pubkey_auth", plugin)
}

const PUBKEY_OPTION_NAME = "github.com/h4sh5/sshoq-pubkey_auth"

type PubkeyAuthOption struct {
	filenames []string
}

func (o *PubkeyAuthOption) Filenames() []string {
	return o.filenames
}

type PubkeyOptionParser struct{}

// FlagName implements config.CLIOptionParser.
func (*PubkeyOptionParser) FlagName() string {
	return "pubkey-for-agent"
}

// IsBoolFlag implements config.CLIOptionParser.
func (*PubkeyOptionParser) IsBoolFlag() bool {
	return false
}

// OptionConfigName implements config.OptionParser.
func (*PubkeyOptionParser) OptionConfigName() string {
	return "IdentityFile"
}

// expandPaths expands the identity paths parsed from the SSH config file or
// from the command line (see util.ExpandPath).
func expandPaths(values []string) []string {
	filenames := make([]string, 0, len(values))
	for _, value := range values {
		filenames = append(filenames, util.ExpandPath(value))
	}
	return filenames
}

// Parse implements config.OptionParser.
func (*PubkeyOptionParser) Parse(values []string) (config.Option, error) {
	filenames := expandPaths(values)

	if os.Getenv("SSH_AUTH_SOCK") == "" {
		log.Warn().Msgf("specified a public key (%v) but no agent is running", filenames)
	}

	return PubkeyAuthOption{
		filenames: filenames,
	}, nil
}

// Usage implements config.CLIOptionParser.
func (*PubkeyOptionParser) Usage() string {
	return "if set, use an agent key whose public key matches the one in the specified path"
}

var _ config.CLIOptionParser = &PrivkeyOptionParser{}

// agentSigningMethod implements jwt.SigningMethod to use the SSH agent with the jwt lib
type agentSigningMethod struct {
	agent agent.ExtendedAgent
	key   ssh.PublicKey
	alg   string
	// toJWS rewrites the signature blob the agent returns into the form the
	// JWT (JWS) format expects. Ed25519 needs none: the SSH blob is already
	// the raw 64-byte signature. ECDSA arrives as MPI(r)||MPI(s) and RSA as a
	// single MPI, while JWS wants fixed-width R||S and an unsigned
	// big-endian integer, so those two are converted (see ssh_sig_to_jws.go).
	toJWS func(blob []byte) ([]byte, error)
	// sk marks a security-key type (Secure Enclave, FIDO). Those keys do not
	// sign the JWT string but a block carrying their user-presence flags and
	// counter (see util/sk_jwt.go), and the agent hands those five bytes in
	// ssh.Signature.Rest next to the signature. They must travel inside the
	// JWS, or no server can rebuild the block the chip signed; the tokens
	// therefore use the sshoq sk-* algorithms, whose signature field is
	// core||flags||counter.
	sk bool
}

func NewAgentSigningMethod(agent agent.ExtendedAgent, key ssh.PublicKey) (*agentSigningMethod, error) {
	ret := &agentSigningMethod{
		key:   key,
		agent: agent,
	}
	switch key.Type() {
	case "ssh-rsa":
		modulusSize, err := util.SSHRSASignatureSize(key)
		if err != nil {
			return nil, err
		}
		ret.alg = "RS256"
		ret.toJWS = func(blob []byte) ([]byte, error) { return util.SSHRSASignatureToJWS(blob, modulusSize) }
	case "ssh-ed25519":
		ret.alg = "EdDSA"
	case "sk-ssh-ed25519@openssh.com":
		// Security-key ed25519 (FIDO tokens): the chip signs a block
		// bundling the JWT with the key's application string, user-presence
		// flags and signature counter, so the JWS carries those fields and
		// the server rebuilds the block (see util/sk_jwt.go).
		ret.alg = util.AlgSKEd25519
		ret.sk = true
	case "ecdsa-sha2-nistp256":
		ret.alg = "ES256"
		ret.toJWS = util.SSHECDSASignatureToJWS
	case "sk-ecdsa-sha2-nistp256@openssh.com":
		// the Apple Secure Enclave's key type on macOS: P-256, but signed
		// the security-key way like sk-ed25519 above
		ret.alg = util.AlgSKECDSA256
		ret.sk = true
	default:
		return nil, fmt.Errorf("unsupported key type %s for agent signing method", key.Type())
	}
	return ret, nil
}

func (m *agentSigningMethod) Verify(signingString string, sig []byte, key interface{}) error {
	panic("not implemented")
}

func (m *agentSigningMethod) Sign(signingString string, key interface{}) ([]byte, error) {
	pk, ok := key.(ssh.PublicKey)
	if !ok {
		return nil, fmt.Errorf("bad key type: %T instead of ssh.PublicKey", pk)
	}
	signature, err := m.agent.SignWithFlags(pk, []byte(signingString), agent.SignatureFlagRsaSha256)
	if err != nil {
		return nil, err
	}
	if m.sk {
		return skJWS(signature)
	}
	if m.toJWS == nil {
		return signature.Blob, nil
	}
	return m.toJWS(signature.Blob)
}

// skJWS builds the security-key JWS signature: the raw signature core
// (R||S fixed-width for P-256, the 64 bytes for ed25519) followed by the five
// authenticator bytes the agent reports next to it. OpenSSH puts the flags
// byte and the counter in ssh.Signature.Rest; variants that leave them on the
// blob tail are accepted too.
func skJWS(signature *ssh.Signature) ([]byte, error) {
	var core, rest []byte
	var err error
	switch signature.Format {
	case "sk-ssh-ed25519@openssh.com":
		core, rest, err = util.SSHSKEd25519SignatureSplit(signature.Blob)
	default:
		core, rest, err = util.SSHECDSASignatureToJWSSplit(signature.Blob)
	}
	if err != nil {
		return nil, err
	}
	trailer := signature.Rest
	if len(rest) > 0 {
		trailer = append(rest, trailer...)
	}
	if len(trailer) != util.SKTrailerLen {
		return nil, fmt.Errorf("security-key signature must come with its %d-byte user-presence and counter fields, got %d",
			util.SKTrailerLen, len(trailer))
	}
	return append(core, trailer...), nil
}

func (m *agentSigningMethod) Alg() string {
	return m.alg
}

type PubkeyAuthMethod struct {
	*agent.Key
}

func NewPubkeyAuthMethod(pubkey *agent.Key) *PubkeyAuthMethod {
	return &PubkeyAuthMethod{pubkey}
}

// PrepareRequestForAuth implements auth.ClientAuthMethod.
func (m *PubkeyAuthMethod) PrepareRequestForAuth(request *http.Request, sshAgent agent.ExtendedAgent, roundTripper *http3.RoundTripper, username string, conversation *ssh3.Conversation) error {
	log.Debug().Msgf("try agent-based pubkey auth using pubkey %s", m.Key.String())

	signingMethod, err := NewAgentSigningMethod(sshAgent, m.Key)
	if err != nil {
		return err
	}

	bearerToken, err := ssh3.BuildJWTBearerToken(signingMethod, m.Key, username, conversation)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", fmt.Sprintf("Bearer %s", bearerToken))
	return nil
}

var pubkeyPluginFunc auth.GetClientAuthMethodsFunc = func(request *http.Request, sshAgent agent.ExtendedAgent, clientConfig *config.Config, roundTripper *http3.RoundTripper) ([]auth.ClientAuthMethod, error) {
	var agentKeys []*agent.Key
	var err error
	if sshAgent != nil {
		agentKeys, err = sshAgent.List()
		if err != nil {
			log.Warn().Msgf("error when interacting with SSH agent: %s", err)
			return nil, nil
		}
	} else {
		log.Warn().Msgf("no SSH agent is connected")
	}
	for _, opt := range clientConfig.Options() {
		if o, ok := opt.(PubkeyAuthOption); ok {
			if len(agentKeys) == 0 {
				log.Warn().Msgf("no SSH key found in agent")
				return nil, nil
			}
			var methods []auth.ClientAuthMethod
			for _, filename := range o.Filenames() {
				keyBytes, err := os.ReadFile(util.ExpandPath(filename))
				if err != nil {
					log.Error().Msgf("could not read public key located at %s: %s", filename, err)
					return nil, err
				}

				pubkey, _, _, _, err := ssh.ParseAuthorizedKey(keyBytes)
				if err != nil {
					// only debug level since OpenSSH's config uses IdentityFile for both pubkeys and privkeys
					log.Debug().Msgf("could not parse public key located at %s: %s", filename, err)
				} else {
					for _, agentKey := range agentKeys {
						if bytes.Equal(agentKey.Marshal(), pubkey.Marshal()) {
							log.Debug().Msgf("key %s found in agent", filename)
							methods = append(methods, NewPubkeyAuthMethod(agentKey))
							break
						}
					}
				}
			}
			return methods, nil
		}
	}
	return nil, nil
}
