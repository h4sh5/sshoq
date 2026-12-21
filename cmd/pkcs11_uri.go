package cmd

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
)

// Parsing of PKCS#11 URIs (RFC 7512), the standard way of naming a key held on a
// PKCS#11 token -- which is how a TPM 2.0, through tpm2-pkcs11, exposes its
// non-exportable private keys. Example:
//
//	pkcs11:object=sshoq-server-key;type=private;pin-source=env:SSHOQ_PKCS11_PIN
//
// This file only parses the URI: it never touches a token, so it can be
// unit-tested everywhere.

// pkcs11KeyQuery is the parsed content of a PKCS#11 URI: everything needed to
// find a private key on a token and to unlock the token.
type pkcs11KeyQuery struct {
	// Object is the CKA_LABEL of the key (the "object=" attribute).
	Object string
	// ID is the CKA_ID of the key (the "id=" attribute), empty when unset.
	ID []byte
	// WantPublic is true for "type=public"; private keys are the default and
	// the only thing this server signs with.
	WantPublic bool

	// Token selectors: when set, the token must match all of them.
	SlotDescription string
	Manufacturer    string
	Model           string
	Serial          string

	// PinValue and PinSource come from the pin-value / pin-source attributes.
	PinValue  string
	PinSource string
}

// parsePKCS11URI parses a RFC 7512 PKCS#11 URI naming a private key. Unknown
// attributes are ignored, as the RFC prescribes, so that a URI carrying extra
// mechanism information still selects the key.
func parsePKCS11URI(raw string) (*pkcs11KeyQuery, error) {
	if raw == "" {
		return nil, errors.New("empty PKCS#11 URI")
	}
	scheme, rest, ok := strings.Cut(raw, ":")
	if !ok || !strings.EqualFold(scheme, "pkcs11") {
		return nil, fmt.Errorf("%q is not a PKCS#11 URI: it must start with \"pkcs11:\"", raw)
	}
	// The optional query part is separated by '?' but, as tpm2-pkcs11 and most
	// tooling accept it, pin attributes may sit in either part: treat both the
	// same and split the whole remainder on ';' and '&'.
	path, query, _ := strings.Cut(rest, "?")
	segments := []string{}
	if path != "" {
		// a trailing '/' separates the token part from the object part; both
		// hold semicolon-separated attributes
		segments = append(segments, strings.Split(path, "/")...)
	}
	if query != "" {
		// attributes in the query part are separated by '&', like in any URL
		segments = append(segments, strings.Split(strings.ReplaceAll(query, "&", ";"), "/")...)
	}

	q := &pkcs11KeyQuery{}
	seen := map[string]bool{}
	for _, segment := range segments {
		for _, attr := range strings.Split(segment, ";") {
			if attr == "" {
				continue
			}
			name, value, ok := strings.Cut(attr, "=")
			if !ok {
				return nil, fmt.Errorf("malformed attribute %q in PKCS#11 URI (expected name=value)", attr)
			}
			// RFC 7512 attribute names are lowercase, but tools such as
			// tpm2_ptool emit Type=/Object= spellings too
			name = strings.ToLower(name)
			if name == "id" {
				// the id is a byte string, conventionally spelled %XX%XX...: it
				// must be decoded before anything else touches it
				if seen[name] {
					return nil, fmt.Errorf("duplicate attribute %q in PKCS#11 URI", name)
				}
				seen[name] = true
				id, err := parsePKCS11ID(value)
				if err != nil {
					return nil, err
				}
				q.ID = id
				continue
			}
			decoded, err := url.PathUnescape(value)
			if err != nil {
				return nil, fmt.Errorf("malformed percent-encoding in attribute %q: %w", attr, err)
			}
			if seen[name] {
				return nil, fmt.Errorf("duplicate attribute %q in PKCS#11 URI", name)
			}
			seen[name] = true
			switch name {
			case "type":
				switch decoded {
				case "private":
				case "public":
					q.WantPublic = true
				case "cert", "secret-key", "hw-feature", "data", "otp-key", "der-key":
					return nil, fmt.Errorf("PKCS#11 object type %q cannot sign: use type=private", decoded)
				default:
					return nil, fmt.Errorf("unknown PKCS#11 object type %q", decoded)
				}
			case "object":
				q.Object = decoded
			case "slot-description":
				q.SlotDescription = decoded
			case "slot-manufacturer", "manufacturer":
				q.Manufacturer = decoded
			case "slot-model", "model":
				q.Model = decoded
			case "slot-serial", "serial", "serial-number":
				q.Serial = decoded
			case "pin-value":
				q.PinValue = decoded
			case "pin-source":
				q.PinSource = decoded
			default:
				// unknown attributes (object-type, token-object, mechanisms in
				// the query...) are ignored on purpose, as RFC 7512 prescribes
			}
		}
	}
	return q, nil
}

// parsePKCS11ID decodes the still-percent-encoded "id" attribute: a byte
// string, conventionally spelled %12%34 (RFC 7512), but the plain-hex spelling
// (id=1234) used by some tooling is accepted as well.
func parsePKCS11ID(value string) ([]byte, error) {
	if value == "" {
		return nil, errors.New("empty id attribute in PKCS#11 URI")
	}
	if strings.Contains(value, "%") {
		b, err := url.PathUnescape(value)
		if err != nil {
			return nil, fmt.Errorf("malformed percent-encoding in the id attribute: %w", err)
		}
		if len(b) == 0 {
			return nil, errors.New("empty id attribute in PKCS#11 URI")
		}
		return []byte(b), nil
	}
	if len(value)%2 == 0 {
		if b, err := hex.DecodeString(value); err == nil {
			return b, nil
		}
	}
	return []byte(value), nil
}

// Pin returns the login PIN for the token: pin-value wins, pin-source=env:NAME
// reads an environment variable, pin-source=file:PATH reads a file (first
// line), stdin is not usable by a daemon and yields an error when it is the
// only source. It returns an empty string and no error when the URI carries no
// PIN at all -- the caller may still find a token that needs none.
func (q *pkcs11KeyQuery) Pin() (string, error) {
	if q.PinValue != "" {
		return q.PinValue, nil
	}
	if q.PinSource == "" {
		return "", nil
	}
	kind, arg, ok := strings.Cut(q.PinSource, ":")
	if !ok {
		return "", fmt.Errorf("malformed pin-source %q (expected env:NAME or file:PATH)", q.PinSource)
	}
	switch kind {
	case "env":
		pin, found := os.LookupEnv(arg)
		if !found {
			return "", fmt.Errorf("the PKCS#11 pin-source names the environment variable %s, which is not set", arg)
		}
		return strings.TrimRight(pin, "\n"), nil
	case "file":
		content, err := os.ReadFile(arg)
		if err != nil {
			return "", fmt.Errorf("cannot read the PKCS#11 pin-source file: %w", err)
		}
		first, _, _ := strings.Cut(string(content), "\n")
		return first, nil
	case "stdin":
		return "", errors.New("PKCS#11 pin-source=stdin cannot be used by a server started without a terminal; use pin-source=env:NAME with a lowercase PIN")
	default:
		return "", fmt.Errorf("unsupported pin-source kind %q (env: and file: are supported)", kind)
	}
}
