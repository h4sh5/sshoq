package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParsePKCS11URI(t *testing.T) {
	q, err := parsePKCS11URI("pkcs11:object=sshoq-server-key;type=private")
	if err != nil {
		t.Fatal(err)
	}
	if q.Object != "sshoq-server-key" {
		t.Errorf("object = %q, want sshoq-server-key", q.Object)
	}
	if q.WantPublic {
		t.Error("type=private must not set WantPublic")
	}
	if q.ID != nil {
		t.Errorf("id = %x, want none", q.ID)
	}
}

func TestParsePKCS11URIIDIsPercentDecoded(t *testing.T) {
	q, err := parsePKCS11URI("pkcs11:type=private;id=%01%ab%FF")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(q.ID), "\x01\xab\xff"; got != want {
		t.Errorf("id = %x, want 01abff", []byte(got))
	}
}

func TestParsePKCS11URIPlainHexID(t *testing.T) {
	q, err := parsePKCS11URI("pkcs11:id=1234")
	if err != nil {
		t.Fatal(err)
	}
	if got := q.ID; len(got) != 2 || got[0] != 0x12 || got[1] != 0x34 {
		t.Errorf("id = %x, want 1234", got)
	}
}

func TestParsePKCS11URIPinAttributes(t *testing.T) {
	q, err := parsePKCS11URI("pkcs11:object=k?pin-value=hunter2")
	if err != nil {
		t.Fatal(err)
	}
	if q.PinValue != "hunter2" {
		t.Errorf("pin-value = %q", q.PinValue)
	}
	q, err = parsePKCS11URI("pkcs11:object=k;pin-source=env:SSHOQ_PKCS11_PIN")
	if err != nil {
		t.Fatal(err)
	}
	if q.PinSource != "env:SSHOQ_PKCS11_PIN" {
		t.Errorf("pin-source = %q", q.PinSource)
	}
}

func TestParsePKCS11URITokenSelectors(t *testing.T) {
	q, err := parsePKCS11URI("pkcs11:slot-description=tpm20;manufacturer=foo;model=st20;serial=00A1;object=k")
	if err != nil {
		t.Fatal(err)
	}
	if q.SlotDescription != "tpm20" || q.Manufacturer != "foo" || q.Model != "st20" || q.Serial != "00A1" {
		t.Errorf("selectors parsed as %+v", q)
	}
}

func TestParsePKCS11URIRejectsNonPKCS11(t *testing.T) {
	for _, bad := range []string{"", "file:/foo", "http:pkcs11", "pkcs11:notanattributepass"} {
		if _, err := parsePKCS11URI(bad); err == nil {
			t.Errorf("parsePKCS11URI(%q) accepted, want an error", bad)
		}
	}
}

func TestParsePKCS11URIRejectsUnsignableTypes(t *testing.T) {
	if _, err := parsePKCS11URI("pkcs11:type=cert"); err == nil {
		t.Error("type=cert must be rejected: a certificate cannot sign")
	}
}

func TestParsePKCS11URIIgnoresUnknownAttributes(t *testing.T) {
	// RFC 7512: unknown attributes must be ignored, e.g. mechanism information
	q, err := parsePKCS11URI("pkcs11:object=k;token-object=true?MECHANISM=0x1041&pin-value=x")
	if err != nil {
		t.Fatal(err)
	}
	if q.Object != "k" || q.PinValue != "x" {
		t.Errorf("parsed as %+v", q)
	}
}

func TestParsePKCS11URIDuplicateAttribute(t *testing.T) {
	if _, err := parsePKCS11URI("pkcs11:object=a;object=b"); err == nil {
		t.Error("a repeated attribute must be an error")
	}
}

func TestPinResolution(t *testing.T) {
	t.Run("value wins", func(t *testing.T) {
		q := &pkcs11KeyQuery{PinValue: "v", PinSource: "env:NOPE"}
		pin, err := q.Pin()
		if err != nil || pin != "v" {
			t.Errorf("got %q, %v", pin, err)
		}
	})
	t.Run("none", func(t *testing.T) {
		pin, err := (&pkcs11KeyQuery{}).Pin()
		if err != nil || pin != "" {
			t.Errorf("got %q, %v", pin, err)
		}
	})
	t.Run("env", func(t *testing.T) {
		t.Setenv("SSHOQ_TEST_PIN", "s3cret\n")
		pin, err := (&pkcs11KeyQuery{PinSource: "env:SSHOQ_TEST_PIN"}).Pin()
		if err != nil || pin != "s3cret" {
			t.Errorf("got %q, %v", pin, err)
		}
	})
	t.Run("env unset", func(t *testing.T) {
		if _, err := (&pkcs11KeyQuery{PinSource: "env:SSHOQ_TEST_ABSENT_PIN"}).Pin(); err == nil {
			t.Error("an unset pin-source variable must be an error, not an empty PIN")
		}
	})
	t.Run("file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "pin")
		if err := os.WriteFile(path, []byte("line1\nline2\n"), 0600); err != nil {
			t.Fatal(err)
		}
		pin, err := (&pkcs11KeyQuery{PinSource: "file:" + path}).Pin()
		if err != nil || pin != "line1" {
			t.Errorf("got %q, %v", pin, err)
		}
	})
	t.Run("stdin is refused by a daemon", func(t *testing.T) {
		if _, err := (&pkcs11KeyQuery{PinSource: "stdin"}).Pin(); err == nil {
			t.Error("pin-source=stdin must fail in a server context")
		}
	})
}

func TestNewPKCS11SignerWithoutTheBuildTag(t *testing.T) {
	// this test runs on the default build; with -tags pkcs11 the real backend
	// needs a token, which a unit test does not have
	_, err := newPKCS11Signer("/definitely/not/here.so", "pkcs11:object=k")
	if err == nil {
		t.Fatal("a token module that cannot be opened must fail the startup")
	}
	if strings.Contains(err.Error(), "built without") {
		// the default build: the point is the helpful rebuild hint
		if !strings.Contains(err.Error(), "-tags pkcs11") {
			t.Errorf("the stub error should tell the operator how to rebuild, got: %v", err)
		}
		return
	}
	if !strings.Contains(err.Error(), "PKCS#11") {
		t.Errorf("the error should mention PKCS#11, got: %v", err)
	}
}

func TestNewPKCS11SignerValidatesURIWhateverTheBuild(t *testing.T) {
	_, err := newPKCS11Signer("", "not-a-uri")
	if err == nil || !strings.Contains(err.Error(), "PKCS#11 URI") {
		t.Errorf("a malformed URI must be reported even without PKCS#11 support, got: %v", err)
	}
}
