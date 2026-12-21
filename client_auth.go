package ssh3

import (
	"crypto"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/h4sh5/sshoq/auth/oidc"
	client_config "github.com/h4sh5/sshoq/client/config"
	"github.com/h4sh5/sshoq/util"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kevinburke/ssh_config"
	"github.com/rs/zerolog/log"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type PasswordAuthMethod struct{}
type OidcAuthMethod struct {
	doPKCE bool
	config *oidc.OIDCConfig
}

func (m *OidcAuthMethod) OIDCConfig() *oidc.OIDCConfig {
	return m.config
}

func (m *OidcAuthMethod) DoPKCE() bool {
	return m.doPKCE
}

type PrivkeyFileAuthMethod struct {
	filename string
}
type AgentAuthMethod struct {
	pubkey ssh.PublicKey
}

func NewPasswordAuthMethod() *PasswordAuthMethod {
	return &PasswordAuthMethod{}
}

func (m *PasswordAuthMethod) IntoIdentity(password string) Identity {
	return passwordIdentity(password)
}

func NewOidcAuthMethod(doPKCE bool, config *oidc.OIDCConfig) *OidcAuthMethod {
	return &OidcAuthMethod{
		doPKCE: doPKCE,
		config: config,
	}
}

func (m *OidcAuthMethod) IntoIdentity(bearerToken string) Identity {
	return rawBearerTokenIdentity(bearerToken)
}

// NewPrivkeyFileAuthMethod returns an auth method using the private key stored
// at filename. The path is expanded the way OpenSSH expands it (see
// util.ExpandPath), so that "~/.ssh/id_example", "~user/.ssh/id_example" and
// "$HOME/.ssh/id_example" all point to the right file.
func NewPrivkeyFileAuthMethod(filename string) *PrivkeyFileAuthMethod {
	return &PrivkeyFileAuthMethod{
		filename: util.ExpandPath(filename),
	}
}

// defaultPrivkeyBasenames lists the private key file names (relative to
// ~/.ssh) that OpenSSH tries by default when no identity file is explicitly
// configured, following the order of ssh_config(5).
var defaultPrivkeyBasenames = []string{
	"id_ed25519",
	"id_rsa",
	"id_ecdsa",
	"id_xmss",
	"id_ed25519_sk",
	"id_ecdsa_sk",
}

// NewDefaultPrivkeyFileAuthMethods returns one PrivkeyFileAuthMethod per
// default private key that exists in the user's ~/.ssh directory (e.g.
// ~/.ssh/id_rsa, ~/.ssh/id_ed25519, ...).
// Similarly to OpenSSH, only keys that actually exist on the filesystem are
// returned, in the order they are tried by OpenSSH. If no default key is
// found (or the home directory cannot be determined), an empty slice is
// returned.
func NewDefaultPrivkeyFileAuthMethods() []*PrivkeyFileAuthMethod {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		log.Warn().Msgf("could not determine home directory to look for default private keys: %s", err)
		return nil
	}
	sshDir := path.Join(homeDir, ".ssh")
	var methods []*PrivkeyFileAuthMethod
	for _, basename := range defaultPrivkeyBasenames {
		filename := path.Join(sshDir, basename)
		info, err := os.Stat(filename)
		if err != nil || info.IsDir() {
			continue
		}
		methods = append(methods, NewPrivkeyFileAuthMethod(filename))
	}
	return methods
}

func (m *PrivkeyFileAuthMethod) Filename() string {
	return m.filename
}

// IntoIdentityWithoutPassphrase returns an SSH3 identity stored on the provided path.
// It supports the same keys as ssh.ParsePrivateKey
// If the private key is encrypted, it returns an ssh.PassphraseMissingError.
func (m *PrivkeyFileAuthMethod) IntoIdentityWithoutPassphrase() (Identity, error) {
	return m.intoIdentity(nil)
}

// IntoIdentityPassphrase returns a passphrase-protected private key stored on the provided path.
// It supports the same keys as ssh.ParsePrivateKey
// If the passphrase is wrong, it returns an x509.IncorrectPasswordError.
func (m *PrivkeyFileAuthMethod) IntoIdentityPassphrase(passphrase string) (Identity, error) {
	return m.intoIdentity(&passphrase)
}

func (m *PrivkeyFileAuthMethod) intoIdentity(passphrase *string) (Identity, error) {

	pemBytes, err := os.ReadFile(m.filename)
	if err != nil {
		return nil, err
	}
	var cryptoSigner crypto.Signer
	var signer interface{}
	var ok bool
	if passphrase == nil {
		signer, err = ssh.ParseRawPrivateKey(pemBytes)
	} else {
		signer, err = ssh.ParseRawPrivateKeyWithPassphrase(pemBytes, []byte(*passphrase))
	}
	if err != nil {
		return nil, err
	}
	// transform the abstract type into a crypto.Signer that can be used with the jwt lib
	if cryptoSigner, ok = signer.(crypto.Signer); !ok {
		return nil, fmt.Errorf("the provided key file does not result in a crypto.Signer type")
	}
	signingMethod, err := util.JWTSigningMethodFromCryptoPubkey(cryptoSigner.Public())
	if err != nil {
		return nil, err
	}
	return &privkeyFileIdentity{
		privkey:       cryptoSigner,
		signingMethod: signingMethod,
	}, nil
}

func NewAgentAuthMethod(pubkey ssh.PublicKey) *AgentAuthMethod {
	return &AgentAuthMethod{
		pubkey: pubkey,
	}
}

// A prerequisite of calling this methiod is that the provided pubkey is explicitly listed by the agent
// This can be verified beforehand by calling agent.List()
func (m *AgentAuthMethod) IntoIdentity(agent agent.ExtendedAgent) Identity {
	return &agentBasedIdentity{
		pubkey: m.pubkey,
		agent:  agent,
	}
}

// a generic way to generate SSH3 identities to populate the HTTP Authorization header
type Identity interface {
	SetAuthorizationHeader(req *http.Request, username string, conversation *Conversation) error
	// provides an authentication name that can be used as a hint for the server in the url query params
	AuthHint() string
	fmt.Stringer
}

// represents private keys stored in a classical file
type privkeyFileIdentity struct {
	privkey       crypto.Signer
	signingMethod jwt.SigningMethod
}

func (i *privkeyFileIdentity) SetAuthorizationHeader(req *http.Request, username string, conversation *Conversation) error {
	bearerToken, err := BuildJWTBearerToken(i.signingMethod, i.privkey, username, conversation)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", bearerToken))
	return nil
}

func (i *privkeyFileIdentity) AuthHint() string {
	return "pubkey"
}

func (i *privkeyFileIdentity) String() string {
	return fmt.Sprintf("pubkey-identity: ALG=%s", i.signingMethod.Alg())
}

type agentSigningMethod struct {
	Agent agent.ExtendedAgent
	Key   ssh.PublicKey
}

func (m *agentSigningMethod) Verify(signingString string, sig []byte, key interface{}) error {
	panic("not implemented")
}

func (m *agentSigningMethod) Sign(signingString string, key interface{}) ([]byte, error) {
	pk, ok := key.(ssh.PublicKey)
	if !ok {
		return nil, fmt.Errorf("bad key type: %T instead of ssh.PublicKey", pk)
	}
	signature, err := m.Agent.SignWithFlags(pk, []byte(signingString), agent.SignatureFlagRsaSha256)
	if err != nil {
		return nil, err
	}
	// the agent answers in SSH wire format; the JWT wants the JWS form, which
	// differs for ECDSA (fixed-width R||S instead of MPI(r)||MPI(s)) and RSA
	// (unsigned big-endian padded to the modulus instead of an MPI). Ed25519,
	// plain or security-key, is already raw in both worlds.
	switch m.Key.Type() {
	case "ecdsa-sha2-nistp256", "sk-ecdsa-sha2-nistp256@openssh.com":
		return util.SSHECDSASignatureToJWS(signature.Blob)
	case "ssh-rsa":
		modulusSize, err := util.SSHRSASignatureSize(m.Key)
		if err != nil {
			return nil, err
		}
		return util.SSHRSASignatureToJWS(signature.Blob, modulusSize)
	}
	return signature.Blob, nil
}

func (m *agentSigningMethod) Alg() string {
	switch m.Key.Type() {
	case "ssh-rsa":
		return "RS256"
	case "ssh-ed25519", "sk-ssh-ed25519@openssh.com":
		// security keys (FIDO tokens, the Apple Secure Enclave through
		// /usr/lib/ssh-keychain.dylib): the user-presence fields the agent
		// trails are not carried by the JWT, user presence being enforced by
		// the hardware when the signature is made
		return "EdDSA"
	case "ecdsa-sha2-nistp256", "sk-ecdsa-sha2-nistp256@openssh.com":
		return "ES256"
	}
	return ""
}

// represents an identity using a running SSH agent
type agentBasedIdentity struct {
	pubkey ssh.PublicKey
	agent  agent.ExtendedAgent
}

func (i *agentBasedIdentity) SetAuthorizationHeader(req *http.Request, username string, conversation *Conversation) error {
	signingMethod := &agentSigningMethod{
		Agent: i.agent,
		Key:   i.pubkey,
	}

	bearerToken, err := BuildJWTBearerToken(signingMethod, i.pubkey, username, conversation)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", bearerToken))
	return nil
}

func (i *agentBasedIdentity) AuthHint() string {
	return "pubkey"
}

func (i *agentBasedIdentity) String() string {
	retval := "agent-identity"
	if stringer, ok := i.pubkey.(fmt.Stringer); ok {
		retval = fmt.Sprintf("%s: %s", retval, stringer.String())
	}
	return retval
}

type passwordIdentity string

func (i passwordIdentity) SetAuthorizationHeader(req *http.Request, username string, conversation *Conversation) error {
	req.SetBasicAuth(username, string(i))
	return nil
}

func (i passwordIdentity) AuthHint() string {
	return "password"
}

func (i passwordIdentity) String() string {
	return "password-identity"
}

type rawBearerTokenIdentity string

func (i rawBearerTokenIdentity) SetAuthorizationHeader(req *http.Request, username string, conversation *Conversation) error {
	req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", string(i)))
	return nil
}

func (i rawBearerTokenIdentity) AuthHint() string {
	return "jwt"
}

func (i rawBearerTokenIdentity) String() string {
	return "raw-bearer-identity"
}

// parseEnvConfigEntries returns "NAME=VALUE" pairs from the SetEnv and
// SendEnv directives of the ssh config for the given host, following
// OpenSSH's semantics:
//   - SetEnv takes a single "name=value" argument (the value may be quoted
//     and may contain further '=' characters). Entries without a name are
//     silently skipped, like OpenSSH does.
//   - SendEnv takes a variable name; its value is resolved from the local
//     environment. If the variable is not set, the entry is silently skipped.
//
// SetEnv entries come first (in config order), then SendEnv entries.
func parseEnvConfigEntries(host string, config *ssh_config.Config) []string {
	// envVars preserves the first-occurrence order of the variable names;
	// if the same name appears several times, the last value wins (like
	// OpenSSH, where the last matching entry is the one that takes effect).
	envIndex := make(map[string]int)
	var envVars []string
	addEnvVar := func(name, value string) {
		kv := name + "=" + value
		if idx, exists := envIndex[name]; exists {
			envVars[idx] = kv
		} else {
			envIndex[name] = len(envVars)
			envVars = append(envVars, kv)
		}
	}

	setEnvs, err := config.GetAll(host, "SetEnv")
	if err != nil {
		log.Warn().Msgf("could not get SetEnv entries for %s from ssh config: %s", host, err)
		return nil
	}
	for _, entry := range setEnvs {
		name, value, ok := strings.Cut(entry, "=")
		if !ok || name == "" {
			log.Warn().Msgf("ignoring invalid SetEnv entry %q in ssh config for %s: expected a name=value argument, like OpenSSH", entry, host)
			continue
		}
		addEnvVar(name, value)
	}
	sendEnvs, err := config.GetAll(host, "SendEnv")
	if err != nil {
		log.Warn().Msgf("could not get SendEnv entries for %s from ssh config: %s", host, err)
		return envVars
	}
	for _, name := range sendEnvs {
		if name == "" {
			log.Warn().Msgf("ignoring empty SendEnv entry in ssh config for %s", host)
			continue
		}
		value, ok := os.LookupEnv(name)
		if !ok {
			// same as OpenSSH: if the variable is not set locally,
			// it is simply not sent
			continue
		}
		addEnvVar(name, value)
	}
	return envVars
}

func GetConfigForHost(host string, config *ssh_config.Config, pluginsOptionsParsers map[client_config.OptionName]client_config.OptionParser) (hostname string, port int, user string, urlPath string, authMethodsToTry []interface{}, pluginOptions map[client_config.OptionName]client_config.Option, envVars []string, err error) {
	pluginOptions = make(map[client_config.OptionName]client_config.Option)
	port = -1
	if config == nil {
		return
	}
	hostname, err = config.Get(host, "HostName")
	if err != nil {
		log.Error().Msgf("Could not get HostName from config: %s", err)
		return
	}
	portStr, err := config.Get(host, "Port")
	if err != nil {
		log.Error().Msgf("Could not get Port from config: %s", err)
		return
	}
	user, err = config.Get(host, "User")
	if err != nil {
		log.Error().Msgf("Could not get User from config: %s", err)
		return
	}
	urlPath, err = config.Get(host, "URLPath")
	if err != nil {
		log.Error().Msgf("Could not get URLPath from config: %s", err)
		return
	}
	if len(urlPath) > 0 && urlPath[0] != '/' {
		log.Error().Msgf("Non-empty URLPath in config file must start by a '/'")
		err = util.InvalidConfig{
			Field: "URLPath",
			Value: urlPath,
		}
		return
	}
	p, err := strconv.Atoi(portStr)
	if err == nil {
		port = p
	}
	identityFiles, err := config.GetAll(host, "IdentityFile")
	if err != nil {
		log.Error().Msgf("Could not get IdentityFiles from config: %s", err)
		return
	}
	for _, identityFile := range identityFiles {
		authMethodsToTry = append(authMethodsToTry, NewPrivkeyFileAuthMethod(identityFile))
	}

	log.Debug().Msgf("parsing options using option parsers: %+v", pluginsOptionsParsers)
	for optionName, optionParser := range pluginsOptionsParsers {
		log.Debug().Msgf("search for option %s (%s) in config", optionName, optionParser.OptionConfigName())
		var optionValues []string
		optionValues, err = config.GetAll(host, optionParser.OptionConfigName())
		if err != nil {
			log.Error().Msgf("config.Get returned an error: %s", err)
			return
		}
		if optionValues != nil {
			var option client_config.Option
			log.Debug().Msgf("found value(s) for %s: %s", optionParser.OptionConfigName(), optionValues)
			option, err = optionParser.Parse(optionValues)
			if err != nil {
				log.Error().Msgf("config option parser returned an error: %s", err)
				return
			}
			pluginOptions[optionName] = option
		}
	}

	envVars = parseEnvConfigEntries(host, config)
	return hostname, port, user, urlPath, authMethodsToTry, pluginOptions, envVars, nil
}

func BuildJWTBearerToken(signingMethod jwt.SigningMethod, key interface{}, username string, conversation *Conversation) (string, error) {
	convID := conversation.ConversationID()
	b64ConvID := base64.StdEncoding.EncodeToString(convID[:])
	token := jwt.NewWithClaims(signingMethod, jwt.MapClaims{
		"iss":       username,
		"iat":       jwt.NewNumericDate(time.Now()),
		"exp":       jwt.NewNumericDate(time.Now().Add(10 * time.Second)),
		"sub":       "ssh3",
		"aud":       "unused",
		"client_id": fmt.Sprintf("ssh3-%s", username),
		"jti":       b64ConvID,
	})

	// the jwt lib handles "any kind" of crypto signer
	signedString, err := token.SignedString(key)
	if err != nil {
		return "", fmt.Errorf("could not sign token: %s", err)
	}
	return signedString, nil
}
