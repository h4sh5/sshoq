package cmd

import (
	"context"
	"crypto"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/h4sh5/sshoq/util"
	"github.com/quic-go/quic-go"
)

// countingSigner stands in for the TPM-backed signer of the pkcs11 build: a
// crypto.Signer whose key the TLS stack can use but never read. The real one
// sends the digest to the chip; this one counts how often it was asked to sign
// and signs in memory, which is exactly the interface the rest of the code
// depends on.
type countingSigner struct {
	key    crypto.Signer
	signs  atomic.Int32
	public atomic.Int32
}

func (s *countingSigner) Public() crypto.PublicKey {
	s.public.Add(1)
	return s.key.Public()
}

func (s *countingSigner) Sign(rnd io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.signs.Add(1)
	return s.key.Sign(rnd, digest, opts)
}

// newTestCertFileAndSigner writes a fresh self-signed certificate to a file in
// dir and returns its path together with a signer over the matching private
// key: the shape of a TPM deployment, where the server holds the certificate
// file and the key lives elsewhere.
func newTestCertFileAndSigner(t *testing.T, dir string) (string, crypto.PrivateKey) {
	t.Helper()
	pubkey, privkey, err := util.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	template, err := util.GenerateCert(privkey)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "unused-key.pem")
	if err := util.DumpCertAndKeyToFiles(template, pubkey, privkey, certPath, keyPath); err != nil {
		t.Fatal(err)
	}
	// delete the key file: on the machine we test with, it stands for the TPM,
	// the certificate is all the server is supposed to have read from disk
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	return certPath, privkey
}

func TestTLSCertificateWithSignerAssemblesTheChain(t *testing.T) {
	dir := t.TempDir()
	certPath, privkey := newTestCertFileAndSigner(t, dir)

	signer := &countingSigner{key: privkey.(crypto.Signer)}
	certificate, err := tlsCertificateWithSigner(certPath, signer)
	if err != nil {
		t.Fatal(err)
	}
	if len(certificate.Certificate) != 1 {
		t.Fatalf("chain of %d certificates, want 1", len(certificate.Certificate))
	}
	// the private key in the tls.Certificate is the signer, not any parsed file
	if certificate.PrivateKey != crypto.PrivateKey(signer) {
		t.Error("tls.Certificate.PrivateKey is not the provided signer")
	}
	// and it is a fullchain file: all CERTIFICATE blocks are kept
	leafPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	fullchain := filepath.Join(dir, "fullchain.pem")
	if err := os.WriteFile(fullchain, append(append([]byte{}, leafPEM...), leafPEM...), 0644); err != nil {
		t.Fatal(err)
	}
	chain, err := tlsCertificateWithSigner(fullchain, signer)
	if err != nil {
		t.Fatal(err)
	}
	if len(chain.Certificate) != 2 {
		t.Errorf("fullchain of %d certificates, want 2", len(chain.Certificate))
	}
}

func TestTLSCertificateWithSignerRejectsAMismatchedKey(t *testing.T) {
	dir := t.TempDir()
	certPath, _ := newTestCertFileAndSigner(t, dir)
	_, otherKey, err := util.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tlsCertificateWithSigner(certPath, otherKey.(crypto.Signer)); err == nil {
		t.Fatal("a signer holding another key must be rejected at startup, not at the first handshake")
	}
}

func TestTLSCertificateWithSignerRejectsANonCertificateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "garbage.pem")
	if err := os.WriteFile(path, []byte("hello\n"), 0644); err != nil {
		t.Fatal(err)
	}
	signer := &countingSigner{}
	if _, err := tlsCertificateWithSigner(path, signer); err == nil {
		t.Error("a file with no PEM certificate must fail")
	}
	if _, err := tlsCertificateWithSigner(filepath.Join(t.TempDir(), "missing.pem"), signer); err == nil {
		t.Error("a missing certificate file must fail")
	}
	if _, err := tlsCertificateWithSigner("x", nil); err == nil {
		t.Error("a nil signer must fail")
	}
}

// The acceptance test for the feature, minus the chip: the server's TLS
// credentials are a certificate file plus a crypto.Signer, and a TLS
// handshake completes over that, with the key never present as a file.
func TestSignerBackedCertificateCompletesATLSHandshake(t *testing.T) {
	dir := t.TempDir()
	certPath, privkey := newTestCertFileAndSigner(t, dir)
	signer := &countingSigner{key: privkey.(crypto.Signer)}
	certificate, err := tlsCertificateWithSigner(certPath, signer)
	if err != nil {
		t.Fatal(err)
	}

	clientPipe, serverPipe := net.Pipe()
	defer clientPipe.Close()
	defer serverPipe.Close()

	serverDone := make(chan error, 1)
	go func() {
		server := tls.Server(serverPipe, &tls.Config{Certificates: []tls.Certificate{certificate}})
		state, err := handshakeWithDeadline(server)
		if err == nil {
			// keep the server side alive long enough for the client to finish
			_ = state
			serverDone <- nil
		} else {
			serverDone <- err
		}
	}()

	client := tls.Client(clientPipe, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}})
	if _, err := handshakeWithDeadline(client); err != nil {
		t.Fatalf("client handshake: %s", err)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("server handshake: %s", err)
	}
	if signer.signs.Load() == 0 {
		t.Error("the handshake never asked the signer to sign: the certificate verify signature must go through the crypto.Signer")
	}
}

// The same, but over QUIC: the transport sshoq-server actually runs, so that
// the ALPN, the early handshake and the certificate verify all pass through a
// signer-backed tls.Config, exactly like http3.Server would use it.
func TestSignerBackedCertificateCompletesAQUICHandshake(t *testing.T) {
	dir := t.TempDir()
	certPath, privkey := newTestCertFileAndSigner(t, dir)
	signer := &countingSigner{key: privkey.(crypto.Signer)}
	certificate, err := tlsCertificateWithSigner(certPath, signer)
	if err != nil {
		t.Fatal(err)
	}

	serverTLS := &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"sshoq-test"}}
	listener, err := quic.ListenAddr("127.0.0.1:0", serverTLS, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	acceptErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept(context.Background())
		if err != nil {
			acceptErr <- err
			return
		}
		stream, err := conn.OpenStream()
		if err != nil {
			acceptErr <- err
			return
		}
		defer stream.Close()
		if _, err := stream.Write([]byte("pong")); err != nil {
			acceptErr <- err
			return
		}
		acceptErr <- nil
	}()

	// quic.DialEarly writes with WriteTo, so it needs a unconnected UDP socket
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := quic.DialEarly(ctx, udpConn, listener.Addr(),
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"sshoq-test"}}, &quic.Config{})
	if err != nil {
		t.Fatalf("QUIC dial: %s", err)
	}
	// no explicit Handshake wait in this quic-go version: completing a stream
	// round trip requires the handshake, which is exactly what the exchange
	// below proves
	stream, err := conn.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(stream, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "pong" {
		t.Errorf("read %q over the QUIC connection, want pong", buf)
	}
	if err := <-acceptErr; err != nil {
		t.Fatal(err)
	}
	if signer.signs.Load() == 0 {
		t.Error("the QUIC handshake never used the signer")
	}
}

func TestValidatePkcs11KeyOptions(t *testing.T) {
	// certificate present, no self-signed mode: fine, the key is on the token
	if err := validatePkcs11KeyOptions("/some/cert.pem", true, false); err != nil {
		t.Errorf("valid configuration rejected: %s", err)
	}
	// the certificate must still be a file
	if err := validatePkcs11KeyOptions("/some/cert.pem", false, false); err == nil {
		t.Error("a missing certificate file must be an error with -key-pkcs11")
	}
	// generating a key is meaningless when the key is the one on the token
	if err := validatePkcs11KeyOptions("/some/cert.pem", true, true); err == nil {
		t.Error("-generate-selfsigned-cert must be refused with -key-pkcs11")
	}
}

// helpers wrapping the util certificate machinery, so the test above reads as
// a deployment story rather than as x509 plumbing

func handshakeWithDeadline(c interface{ Handshake() error }) (*tls.ConnectionState, error) {
	type result struct {
		state *tls.ConnectionState
		err   error
	}
	done := make(chan result, 1)
	go func() {
		if hs, ok := c.(interface{ HandshakeContext(context.Context) error }); ok {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			done <- result{nil, hs.HandshakeContext(ctx)}
		} else {
			done <- result{nil, c.Handshake()}
		}
	}()
	select {
	case r := <-done:
		return r.state, r.err
	case <-time.After(15 * time.Second):
		return nil, errors.New("handshake deadlocked")
	}
}
