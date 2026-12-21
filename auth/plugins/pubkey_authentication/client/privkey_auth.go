package client_pubkey_authentication

import (
	"bytes"
	"crypto"
	"fmt"
	"net/http"
	"os"
	"syscall"

	"github.com/golang-jwt/jwt/v5"
	"github.com/h4sh5/sshoq"
	"github.com/h4sh5/sshoq/auth"
	"github.com/h4sh5/sshoq/auth/plugins"
	"github.com/h4sh5/sshoq/client/config"
	"github.com/h4sh5/sshoq/util"
	"github.com/quic-go/quic-go/http3"
	"github.com/rs/zerolog/log"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/term"
)

func init() {
	plugin := auth.ClientAuthPlugin{
		PluginOptions: map[config.OptionName]config.OptionParser{PRIVKEY_OPTION_NAME: &PrivkeyOptionParser{}},
		PluginFunc:    privkeyPluginFunc,
	}
	plugins.RegisterClientAuthPlugin("privkey_auth", plugin)
}

const PRIVKEY_OPTION_NAME = "github.com/h4sh5/sshoq-privkey_auth"

// implements client-side pubkey-based authentication

type PrivkeyAuthOption struct {
	filenames []string
}

func (o *PrivkeyAuthOption) Filenames() []string {
	return o.filenames
}

type PrivkeyOptionParser struct{}

// FlagName implements config.CLIOptionParser.
func (*PrivkeyOptionParser) FlagName() string {
	return "i"
}

// IsBoolFlag implements config.CLIOptionParser.
func (*PrivkeyOptionParser) IsBoolFlag() bool {
	return false
}

// OptionConfigName implements config.OptionParser.
func (*PrivkeyOptionParser) OptionConfigName() string {
	return "IdentityFile"
}

// Parse implements config.OptionParser.
// The filenames are expanded the way OpenSSH does ("~", "~user" and "$HOME"
// constructs), as the values are taken verbatim from the SSH config file or
// from the command line.
func (*PrivkeyOptionParser) Parse(values []string) (config.Option, error) {
	filenames := expandPaths(values)
	return &PrivkeyAuthOption{
		filenames: filenames,
	}, nil
}

// Usage implements config.CLIOptionParser.
func (*PrivkeyOptionParser) Usage() string {
	return "private key file"
}

var _ config.CLIOptionParser = &PrivkeyOptionParser{}

type PrivkeyFileAuthMethod struct {
	filename   string
	passphrase *string
}

func NewPrivkeyFileAuthMethod(filename string) *PrivkeyFileAuthMethod {
	return &PrivkeyFileAuthMethod{
		filename: util.ExpandTildeWithHomeDir(filename),
	}
}

func (m *PrivkeyFileAuthMethod) Filename() string {
	return m.filename
}

func (m *PrivkeyFileAuthMethod) getCryptoMaterial() (crypto.Signer, jwt.SigningMethod, error) {

	keyBytes, err := os.ReadFile(m.filename)
	if err != nil {
		return nil, nil, err
	}
	var cryptoSigner crypto.Signer
	var signer interface{}

	var ok bool
	if m.passphrase == nil {
		signer, err = ssh.ParseRawPrivateKey(keyBytes)
	} else {
		signer, err = ssh.ParseRawPrivateKeyWithPassphrase(keyBytes, []byte(*m.passphrase))
	}
	if err != nil {
		return nil, nil, err
	}
	// transform the abstract type into a crypto.Signer that can be used with the jwt lib
	if cryptoSigner, ok = signer.(crypto.Signer); !ok {
		return nil, nil, fmt.Errorf("the provided key file does not result in a crypto.Signer type")
	}
	signingMethod, err := util.JWTSigningMethodFromCryptoPubkey(cryptoSigner.Public())
	if err != nil {
		return nil, nil, err
	}
	return cryptoSigner, signingMethod, nil
}

// PrepareRequestForAuth implements auth.ClientAuthMethod.
func (m *PrivkeyFileAuthMethod) PrepareRequestForAuth(request *http.Request, sshAgent agent.ExtendedAgent, roundTripper *http3.RoundTripper, username string, conversation *ssh3.Conversation) error {
	log.Debug().Msgf("try file-based privkey auth using file %s", m.Filename())
	fmt.Fprintf(os.Stderr, "Trying private key: %s\n", m.Filename())
	var jwtBearerKey any
	jwtBearerKey, signingMethod, err := m.getCryptoMaterial()
	// the key file did not yield signing material: the public key may be
	// contained in the private key file, or in the matching .pub file, and the
	// agent may hold the key. This is the path both for passphrase-protected
	// keys and for keys whose secret is not a file at all, such as the Apple
	// Secure Enclave keys downloaded with `ssh-keygen -K` through
	// /usr/lib/ssh-keychain.dylib: those files are mere token references only
	// the agent (which ssh-add -K -S populated) can sign with
	if err != nil {
		// the pubkey may be contained in the privkey file
		passphraseErr, isPassphrase := err.(*ssh.PassphraseMissingError)
		var pubkey ssh.PublicKey
		if isPassphrase {
			pubkey = passphraseErr.PublicKey
		}
		if pubkey == nil {
			// if it is not the case, try to find a .pub equivalent, like OpenSSH does
			pubkeyBytes, err := os.ReadFile(fmt.Sprintf("%s.pub", m.Filename()))
			if err == nil {
				filePubkey, _, _, _, err := ssh.ParseAuthorizedKey(pubkeyBytes)
				if err == nil {
					pubkey = filePubkey
				} else {
					log.Warn().Msgf("an error happened when trying to parse the %s.pub file for agent-based authentication: %s", m.Filename(), err)
				}
			}
		}
		var agentKeys []*agent.Key
		if sshAgent != nil {
			agentKeys, err = sshAgent.List()
			if err != nil {
				log.Warn().Msgf("error when listing SSH agent keys: %s", err)
				err = nil
				agentKeys = nil
			}
		}
		// now, try to see of the agent manages this key
		if pubkey != nil {
			for _, agentKey := range agentKeys {
				if bytes.Equal(agentKey.Marshal(), pubkey.Marshal()) {
					log.Debug().Msgf("found key in agent: %s, switch to agent-based pubkey auth", agentKey)
					pubkeyAuthMethod := NewPubkeyAuthMethod(agentKey)
					// handle that using the public key auth plugin
					return pubkeyAuthMethod.PrepareRequestForAuth(request, sshAgent, roundTripper, username, conversation)
				}
			}
		}
		if !isPassphrase {
			// nothing can sign with it: no agent holds the key, and it is not
			// something a passphrase could unlock either
			log.Warn().Msgf("Could not load private key: %s", err)
			return err
		}

		// key not handled by agent, let's try to decrypt it ourselves
		fmt.Printf("passphrase for private key stored in %s:", m.Filename())
		var passphraseBytes []byte
		passphraseBytes, err = term.ReadPassword(int(syscall.Stdin))
		fmt.Println()
		if err != nil {
			log.Error().Msgf("could not get passphrase: %s", err)
			return err
		}
		passphrase := string(passphraseBytes)
		m.passphrase = &passphrase
		jwtBearerKey, signingMethod, err = m.getCryptoMaterial()
		if err != nil {
			log.Error().Msgf("could not load private key: %s", err)
			return err
		}
	}

	if signingMethod == nil || jwtBearerKey == nil {
		return fmt.Errorf("could not obtain signing material for private key: %s", m.Filename())
	}

	bearerToken, err := ssh3.BuildJWTBearerToken(signingMethod, jwtBearerKey, username, conversation)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", fmt.Sprintf("Bearer %s", bearerToken))
	return nil
}

var _ auth.ClientAuthMethod = &PrivkeyFileAuthMethod{}

var privkeyPluginFunc auth.GetClientAuthMethodsFunc = func(request *http.Request, sshAgent agent.ExtendedAgent, clientConfig *config.Config, roundTripper *http3.RoundTripper) ([]auth.ClientAuthMethod, error) {
	for _, opt := range clientConfig.Options() {
		if o, ok := opt.(*PrivkeyAuthOption); ok {
			var methods []auth.ClientAuthMethod
			for _, filename := range o.Filenames() {
				// NewPrivkeyFileAuthMethod expands "~" and "$HOME" constructs,
				// so identity paths coming from the SSH config are resolved
				// against the real home directory
				methods = append(methods, NewPrivkeyFileAuthMethod(filename))
			}
			return methods, nil
		}
	}
	return nil, nil
}
