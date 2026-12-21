//go:build pkcs11

package cmd

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"sync"

	"github.com/miekg/pkcs11"
)

// A crypto.Signer backed by a PKCS#11 token: on a TPM 2.0, through
// tpm2-pkcs11 (or p11-kit), this is how sshoq-server signs TLS handshakes with
// a private key that is non-exportable and never touches the filesystem.
//
// The key is found by its PKCS#11 URI (see pkcs11_uri.go): label and/or id on
// a token selected by description/manufacturer/model/serial, unlocked with the
// PIN the URI points at. The public half is read from the token's public key
// object and cached, so crypto/tls can pick the cipher suites and verify the
// certificate without ever talking to the chip; only the signatures go through
// PKCS#11.

// defaultPKCS11Modules are tried, in order, when -pkcs11-module is not given:
// the usual install locations of the tpm2-pkcs11 library on Linux (package
// paths) and on macOS (Homebrew paths, Apple Silicon and Intel), plus the
// p11-kit proxy module which reaches every module the system knows about.
// macOS note: the TPM on Apple hardware is reachable from user space by
// tpm2-tss/tpm2-pkcs11 built for darwin (brew install tpm2-pkcs11).
var defaultPKCS11Modules = []string{
	// Linux distributions
	"/usr/lib/tpm2_pkcs11.so",
	"/usr/lib64/tpm2_pkcs11.so",
	"/usr/lib/x86_64-linux-gnu/tpm2_pkcs11.so",
	"/usr/lib/aarch64-linux-gnu/tpm2_pkcs11.so",
	"/usr/lib/pkcs11/libtpm2_pkcs11.so",
	// macOS, Homebrew: Apple Silicon then Intel
	"/opt/homebrew/lib/tpm2_pkcs11.so",
	"/usr/local/lib/tpm2_pkcs11.so",
	"/opt/homebrew/lib/pkcs11/tpm2_pkcs11.dylib",
	"/usr/local/lib/pkcs11/tpm2_pkcs11.dylib",
	// p11-kit proxies, Linux then macOS
	"/usr/lib/x86_64-linux-gnu/pkcs11/p11-kit-client.so",
	"/opt/homebrew/lib/p11-kit-client.so",
}

type pkcs11Signer struct {
	// the token round trips are serialised: one session per signer, and most
	// modules (tpm2-pkcs11 among them) do not cope well with concurrent use
	mu      sync.Mutex
	ctx     *pkcs11.Ctx
	session pkcs11.SessionHandle
	key     pkcs11.ObjectHandle
	// pub is cached from the token's public key object: crypto/tls asks for it
	// on every handshake, and implements PublicKeyOperator to skip the
	// interface call.
	pub crypto.PublicKey
}

// newPKCS11Signer opens the private key named by uri on a token of the module
// at modulePath (an empty modulePath tries the default tpm2-pkcs11 locations).
func newPKCS11Signer(modulePath, uri string) (crypto.Signer, error) {
	query, err := parsePKCS11URI(uri)
	if err != nil {
		return nil, err
	}
	if query.WantPublic {
		return nil, errors.New("the PKCS#11 URI selects a public key: the server needs the private key object (type=private)")
	}
	ctx, err := loadPKCS11Module(modulePath)
	if err != nil {
		return nil, err
	}
	slot, err := selectPKCS11Token(ctx, query)
	if err != nil {
		ctx.Finalize()
		ctx.Destroy()
		return nil, err
	}
	session, err := ctx.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		ctx.Finalize()
		ctx.Destroy()
		return nil, fmt.Errorf("cannot open a PKCS#11 session on the token: %w", err)
	}
	pin, err := query.Pin()
	if err != nil {
		ctx.CloseSession(session)
		ctx.Finalize()
		ctx.Destroy()
		return nil, err
	}
	// a token that needs no PIN refuses an empty login on some modules, so the
	// login is only attempted when the URI names a PIN; a token that does need
	// one will say so at signing time, with a hint (see wrapLoginHint)
	if pin != "" {
		if err := ctx.Login(session, pkcs11.CKU_USER, pin); err != nil {
			ctx.CloseSession(session)
			ctx.Finalize()
			ctx.Destroy()
			if pkcs11ErrIs(err, pkcs11.CKR_PIN_INCORRECT) {
				return nil, fmt.Errorf("wrong PKCS#11 PIN (set it with pin-value= in the URI or pin-source=env:NAME): %w", err)
			}
			if !pkcs11ErrIs(err, pkcs11.CKR_USER_ALREADY_LOGGED_IN) {
				return nil, fmt.Errorf("cannot log in to the PKCS#11 token: %w", err)
			}
		}
	}

	key, err := findPKCS11PrivateKey(ctx, session, query)
	if err != nil {
		ctx.CloseSession(session)
		ctx.Finalize()
		ctx.Destroy()
		return nil, err
	}
	pub, err := pkcs11PublicKey(ctx, session, key)
	if err != nil {
		ctx.CloseSession(session)
		ctx.Finalize()
		ctx.Destroy()
		return nil, err
	}
	return &pkcs11Signer{ctx: ctx, session: session, key: key, pub: pub}, nil
}

func loadPKCS11Module(modulePath string) (*pkcs11.Ctx, error) {
	candidates := []string{}
	if modulePath != "" {
		candidates = append(candidates, modulePath)
	} else if fromEnv := os.Getenv("SSHOQ_PKCS11_MODULE"); fromEnv != "" {
		candidates = append(candidates, fromEnv)
	} else {
		candidates = append(candidates, defaultPKCS11Modules...)
	}
	var lastErr error
	for _, candidate := range candidates {
		ctx := pkcs11.New(candidate)
		if ctx == nil {
			lastErr = fmt.Errorf("cannot load the PKCS#11 module %s", candidate)
			continue
		}
		// a module answering CKR_CRYPTOKI_ALREADY_INITIALIZED is usable as is
		if err := ctx.Initialize(); err != nil && !pkcs11ErrIs(err, pkcs11.CKR_CRYPTOKI_ALREADY_INITIALIZED) {
			ctx.Destroy()
			lastErr = fmt.Errorf("cannot initialise the PKCS#11 module %s: %w", candidate, err)
			continue
		}
		return ctx, nil
	}
	return nil, fmt.Errorf("no usable PKCS#11 module: %v (set -pkcs11-module or SSHOQ_PKCS11_MODULE to the path of tpm2_pkcs11.so)", lastErr)
}

func selectPKCS11Token(ctx *pkcs11.Ctx, q *pkcs11KeyQuery) (uint, error) {
	slots, err := ctx.GetSlotList(true)
	if err != nil {
		return 0, fmt.Errorf("cannot list the PKCS#11 tokens: %w", err)
	}
	if len(slots) == 0 {
		return 0, errors.New("the PKCS#11 module reports no token: is the TPM initialized for tpm2-pkcs11 (tpm2_ptool init)?")
	}
	matches := []uint{}
	for _, slot := range slots {
		info, err := ctx.GetTokenInfo(slot)
		if err != nil {
			continue
		}
		if q.SlotDescription != "" && info.Label != q.SlotDescription {
			continue
		}
		if q.Manufacturer != "" && info.ManufacturerID != q.Manufacturer {
			continue
		}
		if q.Model != "" && info.Model != q.Model {
			continue
		}
		if q.Serial != "" && info.SerialNumber != q.Serial {
			continue
		}
		matches = append(matches, slot)
	}
	switch len(matches) {
	case 0:
		return 0, fmt.Errorf("no PKCS#11 token matches the URI (looked at %d token(s) with the slot-description/slot-manufacturer/slot-model/slot-serial attributes)", len(slots))
	case 1:
		return matches[0], nil
	default:
		if q.SlotDescription != "" {
			return 0, fmt.Errorf("%d PKCS#11 tokens share the description %q", len(matches), q.SlotDescription)
		}
		// no selector given and several tokens: take the first, like pkcs11-tool does
		return matches[0], nil
	}
}

func findPKCS11PrivateKey(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, q *pkcs11KeyQuery) (pkcs11.ObjectHandle, error) {
	template := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
	}
	if q.Object != "" {
		template = append(template, pkcs11.NewAttribute(pkcs11.CKA_LABEL, q.Object))
	}
	if len(q.ID) > 0 {
		template = append(template, pkcs11.NewAttribute(pkcs11.CKA_ID, q.ID))
	}
	if err := ctx.FindObjectsInit(session, template); err != nil {
		return 0, fmt.Errorf("cannot search the PKCS#11 token: %w", err)
	}
	objs, more, err := ctx.FindObjects(session, 2)
	if err == nil && more {
		err = errors.New("several PKCS#11 private keys match the URI: narrow it with object= or id=")
	}
	// finish the search whatever happened, so the session stays usable
	if ferr := ctx.FindObjectsFinal(session); err == nil {
		err = ferr
	}
	if err != nil {
		return 0, err
	}
	if len(objs) == 0 {
		what := "private key"
		if q.Object != "" {
			what += fmt.Sprintf(" with label %q", q.Object)
		}
		if len(q.ID) > 0 {
			what += fmt.Sprintf(" with id %x", q.ID)
		}
		return 0, fmt.Errorf("no %s on the PKCS#11 token", what)
	}
	return objs[0], nil
}

// pkcs11PublicKey reads the public half matching a private key object: the key
// type from the private object when the token exposes it, the modulus/exponent
// or the curve/point from the public key object sharing the key's CKA_ID.
func pkcs11PublicKey(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, priv pkcs11.ObjectHandle) (crypto.PublicKey, error) {
	id, err := pkcs11AttributeValue(ctx, session, priv, pkcs11.CKA_ID)
	if err != nil {
		return nil, fmt.Errorf("cannot read the CKA_ID of the PKCS#11 private key: %w", err)
	}
	pubObject, err := findPKCS11Object(ctx, session, pkcs11.CKO_PUBLIC_KEY, id)
	if err != nil {
		return nil, err
	}

	keyType, ktErr := pkcs11AttributeValue(ctx, session, priv, pkcs11.CKA_KEY_TYPE)
	if ktErr != nil {
		// some tokens do not label their private keys: ask the public object
		keyType, ktErr = pkcs11AttributeValue(ctx, session, pubObject, pkcs11.CKA_KEY_TYPE)
	}
	if ktErr != nil {
		return nil, fmt.Errorf("cannot read the CKA_KEY_TYPE of the PKCS#11 key: %w", ktErr)
	}
	switch decodeUint(keyType) {
	case pkcs11.CKK_RSA:
		nBytes, err := pkcs11AttributeValue(ctx, session, pubObject, pkcs11.CKA_MODULUS)
		if err != nil {
			return nil, fmt.Errorf("cannot read the RSA modulus from the token: %w", err)
		}
		eBytes, err := pkcs11AttributeValue(ctx, session, pubObject, pkcs11.CKA_PUBLIC_EXPONENT)
		if err != nil {
			return nil, fmt.Errorf("cannot read the RSA public exponent from the token: %w", err)
		}
		e := decodeUint(eBytes)
		if e == 0 || e > 1<<31-1 {
			return nil, fmt.Errorf("unsupported RSA public exponent %d", e)
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: int(e)}, nil
	case pkcs11.CKK_EC:
		paramsDER, err := pkcs11AttributeValue(ctx, session, pubObject, pkcs11.CKA_EC_PARAMS)
		if err != nil {
			return nil, fmt.Errorf("cannot read the EC parameters from the token: %w", err)
		}
		curve, err := curveFromECParams(paramsDER)
		if err != nil {
			return nil, err
		}
		pointDER, err := pkcs11AttributeValue(ctx, session, pubObject, pkcs11.CKA_EC_POINT)
		if err != nil {
			return nil, fmt.Errorf("cannot read the EC point from the token: %w", err)
		}
		point, err := ecPointFromAttribute(pointDER)
		if err != nil {
			return nil, err
		}
		x, y := elliptic.Unmarshal(curve, point)
		if x == nil {
			return nil, errors.New("the EC point on the token is not a valid point of its curve")
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
	case ckxEcEdwardsValue:
		pointDER, err := pkcs11AttributeValue(ctx, session, pubObject, pkcs11.CKA_EC_POINT)
		if err != nil {
			return nil, fmt.Errorf("cannot read the EdDSA point from the token: %w", err)
		}
		point, err := ecPointFromAttribute(pointDER)
		if err != nil {
			return nil, err
		}
		if len(point) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("unsupported EdDSA key size %d (only Ed25519 is supported)", len(point))
		}
		return ed25519.PublicKey(point), nil
	default:
		return nil, fmt.Errorf("unsupported PKCS#11 key type 0x%x", decodeUint(keyType))
	}
}

// ckxEcEdwards is CKK_EC_EDWARDS (PKCS#11 3.0). It is defined here rather than
// taken from the bindings in case the vendored constants predate it.
const ckxEcEdwardsValue = 0x00000087

func findPKCS11Object(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, class uint, id []byte) (pkcs11.ObjectHandle, error) {
	template := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, class),
		pkcs11.NewAttribute(pkcs11.CKA_ID, id),
	}
	if err := ctx.FindObjectsInit(session, template); err != nil {
		return 0, err
	}
	objs, _, err := ctx.FindObjects(session, 1)
	if ferr := ctx.FindObjectsFinal(session); err == nil {
		err = ferr
	}
	if err != nil {
		return 0, err
	}
	if len(objs) == 0 {
		return 0, fmt.Errorf("the token has no public key object with the id %x of the private key: the key pair on the token is incomplete", id)
	}
	return objs[0], nil
}

func pkcs11AttributeValue(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, object pkcs11.ObjectHandle, attrType uint) ([]byte, error) {
	template := []*pkcs11.Attribute{pkcs11.NewAttribute(attrType, nil)}
	got, err := ctx.GetAttributeValue(session, object, template)
	if err != nil {
		return nil, err
	}
	if len(got) == 0 || got[0].Value == nil {
		return nil, fmt.Errorf("the token did not return attribute 0x%x", attrType)
	}
	return got[0].Value, nil
}

// curveFromECParams decodes the DER-encoded curve OID stored in CKA_EC_PARAMS.
func curveFromECParams(der []byte) (elliptic.Curve, error) {
	var oid asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(der, &oid); err != nil {
		return nil, fmt.Errorf("cannot parse the EC curve parameters from the token: %w", err)
	}
	switch oid.String() {
	case "1.2.840.10045.3.1.7": // prime256v1 / P-256
		return elliptic.P256(), nil
	case "1.3.132.0.34": // secp384r1 / P-384
		return elliptic.P384(), nil
	case "1.3.132.0.35": // secp521r1 / P-521
		return elliptic.P521(), nil
	default:
		return nil, fmt.Errorf("unsupported EC curve %s on the token (P-256, P-384 and P-521 are supported)", oid)
	}
}

// ecPointFromAttribute (the CKA_EC_POINT unwrapping, shared with the default
// build) lives in pkcs11_encoding.go.

// Sign implements crypto.Signer: the digest goes to the token, the signature
// comes back, the key never does.
func (s *pkcs11Signer) Public() crypto.PublicKey {
	return s.pub
}

// PublicCryptoPubKey implements crypto.PublicKeyOperator, so that crypto/tls
// caches the public half instead of asking for it on each handshake.
func (s *pkcs11Signer) PublicCryptoPubKey(key crypto.PublicKey) (crypto.PublicKey, error) {
	return s.pub, nil
}

func (s *pkcs11Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	mechanism, data, err := pkcs11SigningRequest(s.pub, digest, opts)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ctx.SignInit(s.session, []*pkcs11.Mechanism{mechanism}, s.key); err != nil {
		return nil, wrapLoginHint(err)
	}
	signature, err := s.ctx.Sign(s.session, data)
	if err != nil {
		return nil, wrapLoginHint(err)
	}
	return signature, nil
}

func wrapLoginHint(err error) error {
	if pkcs11ErrIs(err, pkcs11.CKR_USER_NOT_LOGGED_IN) {
		return fmt.Errorf("%w: the token asks for a PIN, give it with pin-value= in the -key-pkcs11 URI or pin-source=env:NAME", err)
	}
	return err
}

// pkcs11SigningRequest maps the key type and the crypto/tls signer options to
// a PKCS#11 mechanism and to the data to hand to C_Sign. crypto/tls hands over
// the digest to sign, so raw-digest mechanisms are used: CKM_RSA_PKCS signs
// exactly what is given, CKM_RSA_PKCS_PSS takes the padding parameters (and
// not CKM_SHAxxx_RSA_PKCS_PSS, which would hash the digest a second time), and
// CKM_ECDSA gets the digest fitted to the size of the curve order.
func pkcs11SigningRequest(pub crypto.PublicKey, digest []byte, opts crypto.SignerOpts) (*pkcs11.Mechanism, []byte, error) {
	switch key := pub.(type) {
	case *rsa.PublicKey:
		if pss, ok := opts.(*rsa.PSSOptions); ok {
			hashMech, mgf, hashSize, err := rsaHashMechanisms(pss.Hash)
			if err != nil {
				return nil, nil, err
			}
			saltLen := pss.SaltLength
			switch saltLen {
			case rsa.PSSSaltLengthAuto:
				saltLen = key.Size() - 2 - hashSize
			case rsa.PSSSaltLengthEqualsHash:
				saltLen = hashSize
			}
			if saltLen < 0 {
				return nil, nil, errors.New("RSA key too small for a PSS signature with this hash")
			}
			return &pkcs11.Mechanism{
				Mechanism: pkcs11.CKM_RSA_PKCS_PSS,
				Parameter: pkcs11.NewPSSParams(hashMech, mgf, uint(saltLen)),
			}, digest, nil
		}
		return &pkcs11.Mechanism{Mechanism: pkcs11.CKM_RSA_PKCS}, digest, nil
	case *ecdsa.PublicKey:
		// CKM_ECDSA expects a digest truncated or padded to the exact size of
		// the curve order, while crypto/tls passes the full hash of the
		// handshake context (SHA-512 on a P-256 key, for one)
		size := (key.Curve.Params().BitSize + 7) / 8
		return &pkcs11.Mechanism{Mechanism: pkcs11.CKM_ECDSA}, adjustDigestLength(digest, size), nil
	case ed25519.PublicKey:
		// CKM_ED25519 signs the message itself: what crypto/tls passes as the
		// "digest" of an Ed25519 signature is the message to sign
		return &pkcs11.Mechanism{Mechanism: ckMechEd25519}, digest, nil
	default:
		return nil, nil, fmt.Errorf("unsupported key type %T on the token", pub)
	}
}

func rsaHashMechanisms(h crypto.Hash) (uint, uint, int, error) {
	switch h {
	case crypto.SHA256:
		return pkcs11.CKM_SHA256, pkcs11.CKG_MGF1_SHA256, 32, nil
	case crypto.SHA384:
		return pkcs11.CKM_SHA384, pkcs11.CKG_MGF1_SHA384, 48, nil
	case crypto.SHA512:
		return pkcs11.CKM_SHA512, pkcs11.CKG_MGF1_SHA512, 64, nil
	default:
		return 0, 0, 0, fmt.Errorf("unsupported hash %s for RSA-PSS", h)
	}
}

// ckMechEd25519 is CKM_ED25519 from PKCS#11 3.0.
const ckMechEd25519 = 0x00001044

func pkcs11ErrIs(err error, code uint) bool {
	var perr pkcs11.Error
	if errors.As(err, &perr) {
		return uint(perr) == code
	}
	return false
}
