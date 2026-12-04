package secrets

import (
	"bytes"
	"encoding/base64"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testBox(t *testing.T) *Box {
	t.Helper()
	b, err := NewBox(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSealOpen(t *testing.T) {
	b := testBox(t)
	sealed, err := b.Seal("accounts:1:secrets", []byte(`{"token":"s3cr3t"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sealed, "v1:") || strings.Contains(sealed, "s3cr3t") {
		t.Fatalf("unexpected ciphertext %q", sealed)
	}
	plain, err := b.Open("accounts:1:secrets", sealed)
	if err != nil || string(plain) != `{"token":"s3cr3t"}` {
		t.Fatalf("open: %q %v", plain, err)
	}
	// Bound to its place: another row must not open it.
	if _, err := b.Open("accounts:2:secrets", sealed); err != ErrDecrypt {
		t.Fatalf("moved ciphertext opened: %v", err)
	}
	other, _ := NewBox(bytes.Repeat([]byte{8}, 32))
	if _, err := other.Open("accounts:1:secrets", sealed); err != ErrDecrypt {
		t.Fatalf("wrong key opened: %v", err)
	}
	if _, err := b.Open("x", "garbage"); err != ErrDecrypt {
		t.Fatal("garbage opened")
	}
	if p, err := b.Open("x", ""); err != nil || p != nil {
		t.Fatal("empty value must open to nil")
	}
	// Fresh nonce every time.
	s2, _ := b.Seal("accounts:1:secrets", []byte(`{"token":"s3cr3t"}`))
	if s2 == sealed {
		t.Fatal("nonce reused")
	}
}

func TestLoadKey(t *testing.T) {
	dir := t.TempDir()
	k1, err := LoadKey(dir, "")
	if err != nil || len(k1) != 32 {
		t.Fatalf("create: %v", err)
	}
	fi, err := os.Stat(filepath.Join(dir, "secret.key"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode: %v %v", fi, err)
	}
	k2, err := LoadKey(dir, "")
	if err != nil || !bytes.Equal(k1, k2) {
		t.Fatal("reload returned another key")
	}
	env := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	k3, err := LoadKey(dir, env)
	if err != nil || !bytes.Equal(k3, bytes.Repeat([]byte{1}, 32)) {
		t.Fatal("env key ignored")
	}
	if _, err := LoadKey(dir, "c2hvcnQ="); err == nil {
		t.Fatal("short env key accepted")
	}
	if err := os.WriteFile(filepath.Join(dir, "secret.key"), []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKey(dir, ""); err == nil {
		t.Fatal("damaged key file accepted")
	}
}

func TestRedactor(t *testing.T) {
	r := NewRedactor()
	r.Add("tok/en+1=")
	r.AddBasicAuth("user", "pa ss!")
	r.Add("ab") // too short, ignored
	cases := []string{
		"plain tok/en+1= here",
		"query token=" + url.QueryEscape("tok/en+1="),
		"b64 " + base64.StdEncoding.EncodeToString([]byte("tok/en+1=")),
		"basic " + base64.StdEncoding.EncodeToString([]byte("user:pa ss!")),
	}
	for _, c := range cases {
		out := r.Redact(c)
		if strings.Contains(out, "tok/en") || strings.Contains(out, "pa ss!") || !strings.Contains(out, "***") {
			t.Errorf("not redacted: %q → %q", c, out)
		}
	}
	if got := r.Redact("tab and abc"); got != "tab and abc" {
		t.Errorf("short value redacted: %q", got)
	}
	var nilR *Redactor
	if nilR.Redact("x") != "x" {
		t.Error("nil redactor")
	}
}
