package cmd

import (
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

// The server's TLS credentials: a certificate chain, always a file, and the
// private key which signs the handshakes. The key is normally the -key file,
// but it may instead be any crypto.Signer -- a TPM 2.0 through PKCS#11, for
// example -- in which case the private key never touches the filesystem.
// See pkcs11_signer.go for the token-backed signer and pkcs11_uri.go for how
// such a key is named.

// tlsCertificateWithSigner assembles the tls.Certificate that the QUIC server
// presents: the certificate chain read from certPath (a PEM file, possibly a
// fullchain), paired with signer, which holds the private key. Nothing here
// requires the key to be a file.
func tlsCertificateWithSigner(certPath string, signer crypto.Signer) (tls.Certificate, error) {
	if signer == nil {
		return tls.Certificate{}, errors.New("no private key signer was provided")
	}
	chainPEM, err := os.ReadFile(certPath)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("cannot read the certificate file %s: %w", certPath, err)
	}
	var chain [][]byte
	for {
		var block *pem.Block
		block, chainPEM = pem.Decode(chainPEM)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			chain = append(chain, block.Bytes)
		}
	}
	if len(chain) == 0 {
		return tls.Certificate{}, fmt.Errorf("no PEM certificate found in %s", certPath)
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("cannot parse the certificate in %s: %w", certPath, err)
	}
	// A token answers with whatever key it holds: if it is not the key of this
	// certificate, the handshake fails later with an obscure decrypt error on
	// the client side. Checking the public halves now turns that into a clear
	// startup message.
	if !publicKeysMatch(signer.Public(), leaf.PublicKey) {
		return tls.Certificate{}, fmt.Errorf("the private key does not match the certificate %s: the certificate carries a %T public key, the signer holds a %T",
			certPath, leaf.PublicKey, signer.Public())
	}
	return tls.Certificate{Certificate: chain, PrivateKey: signer, Leaf: leaf}, nil
}

// publicKeysMatch compares two public keys by their standard marshalling, so
// that it works for every key type without a per-type switch.
func publicKeysMatch(a, b crypto.PublicKey) bool {
	if a == nil || b == nil {
		return false
	}
	aBytes, err := x509.MarshalPKIXPublicKey(a)
	if err != nil {
		return false
	}
	bBytes, err := x509.MarshalPKIXPublicKey(b)
	if err != nil {
		return false
	}
	if len(aBytes) != len(bBytes) {
		return false
	}
	// constant-time on purpose: cheap, and this compares cryptographic material
	subtle := 0
	for i := range aBytes {
		subtle |= int(aBytes[i] ^ bBytes[i])
	}
	return subtle == 0
}

// validatePkcs11KeyOptions checks that the certificate side is usable when the
// private key comes from a PKCS#11 token instead of the -key file. The
// certificate remains a file (generating one would require holding a new
// private key, which is exactly what the token is there to avoid), and the
// self-signed generation mode, which writes both files, is incompatible.
func validatePkcs11KeyOptions(certPath string, certPathExists, generateSelfSigned bool) error {
	if generateSelfSigned {
		return errors.New("-generate-selfsigned-cert cannot be combined with -key-pkcs11: the key already exists on the token, generate the certificate for it with a normal CSR instead")
	}
	if !certPathExists {
		return fmt.Errorf("the %q certificate file does not exist: with -key-pkcs11, the certificate must be a file (-cert) while the private key stays on the token", certPath)
	}
	return nil
}
