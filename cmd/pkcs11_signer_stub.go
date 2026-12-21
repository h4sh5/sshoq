//go:build !pkcs11

package cmd

import (
	"crypto"
	"errors"
)

// This is the default build of the PKCS#11 signer backend: the binary does not
// link a PKCS#11 library, so a token-held private key cannot be used, but the
// URI is still parsed and reported so that a configuration mistake is visible
// at startup instead of silently ignored.
//
// Build with -tags pkcs11 (e.g. make GO_TAGS=pkcs11) to get the real backend,
// which speaks to a TPM 2.0 through tpm2-pkcs11 or any other PKCS#11 module.

// newPKCS11Signer opens the private key named by the PKCS#11 URI on the token
// provided by the module at modulePath ("" selects the default tpm2-pkcs11
// locations). This build has no PKCS#11 support and always fails.
func newPKCS11Signer(modulePath, uri string) (crypto.Signer, error) {
	// parse first: a malformed URI is a bug in the command line, and the
	// operator deserves to hear about it whatever the build
	if _, err := parsePKCS11URI(uri); err != nil {
		return nil, err
	}
	return nil, errors.New("this sshoq-server binary was built without PKCS#11 support: rebuild with -tags pkcs11 (e.g. make GO_TAGS=pkcs11) to use -key-pkcs11")
}
