// Package secrets encrypts provider credentials at rest (AES-256-GCM) and removes known
// secret values from text before it reaches a log, the history or an event.
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

const (
	keyFile = "secret.key"
	keyLen  = 32
	prefix  = "v1:"
)

// ErrDecrypt is returned when a value cannot be decrypted (wrong key, moved ciphertext or damage).
var ErrDecrypt = errors.New("secret cannot be decrypted")

// Box seals and opens values with one AES-256-GCM key.
type Box struct {
	aead cipher.AEAD
}

// NewBox returns a Box for a 32-byte key.
func NewBox(key []byte) (*Box, error) {
	if len(key) != keyLen {
		return nil, fmt.Errorf("secret key must be %d bytes, got %d", keyLen, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead}, nil
}

// LoadKey returns the key from envKey (base64, 32 bytes) if set, otherwise from
// <dataDir>/secret.key, which is created (0600) with a random key on first use.
func LoadKey(dataDir, envKey string) ([]byte, error) {
	if envKey = strings.TrimSpace(envKey); envKey != "" {
		key, err := base64.StdEncoding.DecodeString(envKey)
		if err != nil {
			return nil, fmt.Errorf("PK95DYNDNS_SECRET_KEY is not valid base64: %w", err)
		}
		if len(key) != keyLen {
			return nil, fmt.Errorf("PK95DYNDNS_SECRET_KEY must decode to %d bytes, got %d", keyLen, len(key))
		}
		return key, nil
	}
	path := filepath.Join(dataDir, keyFile)
	raw, err := os.ReadFile(path)
	if err == nil {
		key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(key) != keyLen {
			return nil, fmt.Errorf("%s is damaged", path)
		}
		_ = os.Chmod(path, 0o600)
		return key, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key := make([]byte, keyLen)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	// O_EXCL: two processes never create two different keys.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := f.WriteString(base64.StdEncoding.EncodeToString(key) + "\n"); err != nil {
		f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return nil, err
	}
	return key, f.Close()
}

// Seal encrypts plaintext. aad binds the ciphertext to its place (e.g. "accounts:7:secrets"),
// so it cannot be copied to another row or field.
func (b *Box) Seal(aad string, plaintext []byte) (string, error) {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := b.aead.Seal(nonce, nonce, plaintext, []byte(aad))
	return prefix + base64.StdEncoding.EncodeToString(out), nil
}

// Open decrypts a value made by Seal with the same aad. An empty value opens to nil.
func (b *Box) Open(aad, sealed string) ([]byte, error) {
	if sealed == "" {
		return nil, nil
	}
	if !strings.HasPrefix(sealed, prefix) {
		return nil, ErrDecrypt
	}
	raw, err := base64.StdEncoding.DecodeString(sealed[len(prefix):])
	if err != nil || len(raw) < b.aead.NonceSize()+b.aead.Overhead() {
		return nil, ErrDecrypt
	}
	ns := b.aead.NonceSize()
	plain, err := b.aead.Open(nil, raw[:ns], raw[ns:], []byte(aad))
	if err != nil {
		return nil, ErrDecrypt
	}
	return plain, nil
}

// Redactor replaces known secret values in text. It is safe for concurrent use.
type Redactor struct {
	mu     sync.RWMutex
	values map[string]struct{}
}

// NewRedactor returns an empty Redactor.
func NewRedactor() *Redactor {
	return &Redactor{values: map[string]struct{}{}}
}

// minSecretLen: shorter values (e.g. "1") would mangle unrelated text and are not worth hiding.
const minSecretLen = 4

// Add registers secret values together with their URL-encoded and base64 forms.
func (r *Redactor) Add(values ...string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, v := range values {
		if len(v) < minSecretLen {
			continue
		}
		for _, form := range []string{
			v,
			url.QueryEscape(v),
			url.PathEscape(v),
			base64.StdEncoding.EncodeToString([]byte(v)),
			base64.RawURLEncoding.EncodeToString([]byte(v)),
		} {
			r.values[form] = struct{}{}
		}
	}
}

// AddBasicAuth registers a password and the "user:password" pair a Basic-auth header carries.
func (r *Redactor) AddBasicAuth(user, password string) {
	if password == "" {
		return
	}
	r.Add(password, user+":"+password)
}

// Redact returns s with every registered value replaced by "***".
func (r *Redactor) Redact(s string) string {
	if r == nil || s == "" {
		return s
	}
	r.mu.RLock()
	vals := make([]string, 0, 4)
	for v := range r.values {
		if strings.Contains(s, v) {
			vals = append(vals, v)
		}
	}
	r.mu.RUnlock()
	// Longest first, so a value inside a longer one does not leave a partial secret behind.
	sort.Slice(vals, func(i, j int) bool { return len(vals[i]) > len(vals[j]) })
	for _, v := range vals {
		s = strings.ReplaceAll(s, v, "***")
	}
	return s
}
