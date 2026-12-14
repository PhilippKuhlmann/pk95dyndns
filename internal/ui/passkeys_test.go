package ui

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"

	"pk95dyndns/internal/store"
)

const (
	uiURL    = "https://dyndns.example.com"
	uiOrigin = "https://dyndns.example.com"
	uiRPID   = "dyndns.example.com"
)

// iCloud Keychain's AAGUID: the list shows "iCloud-Schlüsselbund".
var icloudAAGUID = []byte{0xfb, 0xfc, 0x30, 0x07, 0x15, 0x4e, 0x4e, 0xcc, 0x8c, 0x0b, 0x6e, 0x02, 0x05, 0x57, 0xd7, 0xbd}

var b64 = base64.RawURLEncoding.EncodeToString

// authenticator: a software passkey (ES256, attestation "none") that answers like a browser.
type authenticator struct {
	t      *testing.T
	key    *ecdsa.PrivateKey
	id     []byte
	user   []byte
	count  uint32
	origin string
}

func newAuthenticator(t *testing.T) *authenticator {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	return &authenticator{t: t, key: key, id: id, origin: uiOrigin}
}

// options: the "options" object of an options answer.
type options struct {
	Challenge string `json:"challenge"`
	User      struct {
		ID string `json:"id"`
	} `json:"user"`
	ExcludeCredentials []struct {
		ID string `json:"id"`
	} `json:"excludeCredentials"`
	AllowCredentials []any `json:"allowCredentials"`
}

func parseOptions(t *testing.T, body string) options {
	t.Helper()
	var out struct {
		Options options `json:"options"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil || out.Options.Challenge == "" {
		t.Fatalf("no options: %s", body)
	}
	return out.Options
}

func (a *authenticator) clientData(kind, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": kind, "challenge": challenge, "origin": a.origin, "crossOrigin": false})
	return b
}

// create answers navigator.credentials.create().
func (a *authenticator) create(o options) map[string]any {
	a.t.Helper()
	user, err := base64.RawURLEncoding.DecodeString(o.User.ID)
	if err != nil || len(user) == 0 {
		a.t.Fatalf("user id %q", o.User.ID)
	}
	a.user = user
	pub := a.key.PublicKey
	x, y := make([]byte, 32), make([]byte, 32)
	pub.X.FillBytes(x)
	pub.Y.FillBytes(y)
	cose, err := webauthncbor.Marshal(webauthncose.EC2PublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{KeyType: 2, Algorithm: -7}, Curve: 1, XCoord: x, YCoord: y})
	if err != nil {
		a.t.Fatal(err)
	}
	rp := sha256.Sum256([]byte(uiRPID))
	auth := append([]byte{}, rp[:]...)
	auth = append(auth, 0x45) // UP, UV, AT
	auth = binary.BigEndian.AppendUint32(auth, a.count)
	auth = append(auth, icloudAAGUID...)
	auth = binary.BigEndian.AppendUint16(auth, uint16(len(a.id)))
	auth = append(auth, a.id...)
	auth = append(auth, cose...)
	att, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": auth})
	if err != nil {
		a.t.Fatal(err)
	}
	return map[string]any{"id": b64(a.id), "rawId": b64(a.id), "type": "public-key", "authenticatorAttachment": "platform",
		"clientExtensionResults": map[string]any{},
		"response": map[string]any{"clientDataJSON": b64(a.clientData("webauthn.create", o.Challenge)),
			"attestationObject": b64(att), "transports": []string{"internal"}}}
}

// get answers navigator.credentials.get() (a discoverable passkey: with the user handle).
func (a *authenticator) get(o options) map[string]any {
	a.t.Helper()
	a.count++
	rp := sha256.Sum256([]byte(uiRPID))
	auth := append([]byte{}, rp[:]...)
	auth = append(auth, 0x05) // UP, UV
	auth = binary.BigEndian.AppendUint32(auth, a.count)
	cd := a.clientData("webauthn.get", o.Challenge)
	h := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, auth...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		a.t.Fatal(err)
	}
	return map[string]any{"id": b64(a.id), "rawId": b64(a.id), "type": "public-key", "authenticatorAttachment": "platform",
		"clientExtensionResults": map[string]any{},
		"response": map[string]any{"clientDataJSON": b64(cd), "authenticatorData": b64(auth),
			"signature": b64(sig), "userHandle": b64(a.user)}}
}

func jsonBody(t *testing.T, v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// clock: a settable time for the 5- and 15-minute rules.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type passkeyEnv struct {
	t     *testing.T
	u     *UI
	file  string // the session file
	st    *store.Store
	next  http.Handler
	clock *clock
}

func newPasskeyEnv(t *testing.T, url string) *passkeyEnv {
	next, st := newBackend(t)
	c := &clock{now: time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)}
	e := &passkeyEnv{t: t, st: st, next: next, clock: c, file: filepath.Join(t.TempDir(), "ui-sessions.json")}
	e.u = newUIOn(t, Config{Password: password, URL: url, Store: st, SessionFile: e.file, Now: c.Now}, next)
	return e
}

// restart: a new interface on the same database (a container restart).
func (e *passkeyEnv) restart(c Config) *UI {
	c.Store, c.SessionFile, c.Now = e.st, e.file, e.clock.Now
	if c.URL == "" {
		c.URL = uiURL
	}
	return newUIOn(e.t, c, e.next)
}

// dumpUI: what the interface keeps in the database, as text.
func dumpUI(t *testing.T, st *store.Store) string {
	t.Helper()
	var out strings.Builder
	var raw json.RawMessage
	if _, err := st.GetJSON(passkeyStoreKey, &raw); err != nil {
		t.Fatal(err)
	}
	out.Write(raw)
	return out.String()
}

// loginPage opens the login page and returns the form's CSRF token (the passkey script sends it).
func (c *client) loginPage() string {
	c.t.Helper()
	return find(c.t, formToken, text(c.t, c.do("GET", "/login", "")))
}

func errorOf(t *testing.T, res *http.Response) string {
	t.Helper()
	var out struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal([]byte(text(t, res)), &out)
	return out.Error
}

func wantStatus(t *testing.T, what string, res *http.Response, status int) {
	t.Helper()
	if res.StatusCode != status {
		t.Fatalf("%s: %d, want %d: %s", what, res.StatusCode, status, text(t, res))
	}
}

// register adds a passkey through /account (the session must have the password confirmed).
func register(t *testing.T, c *client, csrf string, a *authenticator, name string) *http.Response {
	t.Helper()
	res := c.do("GET", "/account/passkeys/options", "", "X-CSRF-Token", csrf)
	wantStatus(t, "registration options", res, 200)
	o := parseOptions(t, text(t, res))
	return c.do("POST", "/account/passkeys", jsonBody(t, map[string]any{"name": name, "credential": a.create(o)}), "X-CSRF-Token", csrf)
}

// passkeyLogin signs in on a fresh login page with the passkey.
func passkeyLogin(t *testing.T, c *client, a *authenticator, remember bool) *http.Response {
	t.Helper()
	token := c.loginPage()
	res := c.do("GET", "/login/passkey/options", "", "X-CSRF-Token", token)
	wantStatus(t, "login options", res, 200)
	o := parseOptions(t, text(t, res))
	if len(o.AllowCredentials) != 0 {
		t.Fatalf("allowCredentials not empty: %v", o.AllowCredentials)
	}
	return c.do("POST", "/login/passkey", jsonBody(t, map[string]any{"credential": a.get(o), "remember": remember}), "X-CSRF-Token", token)
}

func TestPasskeysOffWithoutURL(t *testing.T) {
	for name, url := range map[string]string{"no URL": "", "plain HTTP": "http://dyndns.example.com", "IP address": "https://192.0.2.10"} {
		t.Run(name, func(t *testing.T) {
			e := newPasskeyEnv(t, url)
			c := newClient(t, e.u)
			token := c.loginPage()
			for _, r := range []struct{ method, path string }{{"GET", "/login/passkey/options"}, {"POST", "/login/passkey"}} {
				res := c.do(r.method, r.path, `{}`, "X-CSRF-Token", token)
				if res.StatusCode != http.StatusNotFound || errorOf(t, res) != msgNoPasskeys {
					t.Fatalf("%s %s: %d", r.method, r.path, res.StatusCode)
				}
			}
			csrf := c.login("admin", password)
			for _, r := range []struct{ method, path string }{{"GET", "/account/passkeys"}, {"GET", "/account/passkeys/options"},
				{"POST", "/account/passkeys"}, {"DELETE", "/account/passkeys/AAAA"}} {
				res := c.do(r.method, r.path, `{}`, "X-CSRF-Token", csrf)
				if res.StatusCode != http.StatusNotFound || errorOf(t, res) != msgNoPasskeys {
					t.Fatalf("%s %s: %d", r.method, r.path, res.StatusCode)
				}
			}
			// the page itself is there and explains it (the script reads the 404)
			if res := c.do("GET", "/account", ""); res.StatusCode != 200 || !strings.Contains(text(t, res), "<title>Passkeys · PK95 DynDNS</title>") {
				t.Fatalf("/account: %d", res.StatusCode)
			}
		})
	}
}

func TestPasskeyOrigin(t *testing.T) {
	for raw, want := range map[string]string{
		"https://dyndns.example.com":         "dyndns.example.com https://dyndns.example.com",
		"https://Dyndns.Example.com:443/ui/": "dyndns.example.com https://dyndns.example.com",
		"https://dyndns.example.com:8443":    "dyndns.example.com https://dyndns.example.com:8443",
		"http://localhost:8470":              "localhost http://localhost:8470",
		"http://dyndns.example.com":          "",
		"https://192.0.2.10":                 "",
		"https://[2001:db8::1]":              "",
		"dyndns.example.com":                 "",
		"ftp://dyndns.example.com":           "",
	} {
		id, origin, err := passkeyOrigin(raw)
		got := ""
		if err == nil {
			got = id + " " + origin
		}
		if got != want {
			t.Errorf("%s: %q, want %q", raw, got, want)
		}
	}
}

func TestAccountNeedsSessionAndCSRF(t *testing.T) {
	e := newPasskeyEnv(t, uiURL)
	anon := newClient(t, e.u)
	paths := []struct{ method, path string }{{"GET", "/account/passkeys"}, {"GET", "/account/passkeys/options"},
		{"POST", "/account/passkeys"}, {"DELETE", "/account/passkeys/AAAA"}, {"POST", "/account/confirm"}}
	for _, r := range paths {
		if res := anon.do(r.method, r.path, `{}`); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s %s without a session: %d", r.method, r.path, res.StatusCode)
		}
	}
	if res := anon.do("GET", "/account", ""); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login" {
		t.Fatalf("/account without a session: %d", res.StatusCode)
	}
	c := newClient(t, e.u)
	csrf := c.login("admin", password)
	for _, r := range paths {
		if res := c.do(r.method, r.path, `{}`, "X-CSRF-Token", csrf+"x"); res.StatusCode != http.StatusForbidden {
			t.Fatalf("%s %s with a wrong CSRF token: %d", r.method, r.path, res.StatusCode)
		}
	}
	// the login page's paths need its CSRF token too
	fresh := newClient(t, e.u)
	fresh.loginPage()
	for _, r := range []struct{ method, path string }{{"GET", "/login/passkey/options"}, {"POST", "/login/passkey"}} {
		if res := fresh.do(r.method, r.path, `{}`, "X-CSRF-Token", "falsch"); res.StatusCode != http.StatusForbidden {
			t.Fatalf("%s %s without the token: %d", r.method, r.path, res.StatusCode)
		}
	}
}

func TestPasskeyRegisterLoginRemove(t *testing.T) {
	e := newPasskeyEnv(t, uiURL)
	c := newClient(t, e.u)
	csrf := c.login("admin", password) // a password login confirms the password
	a := newAuthenticator(t)

	if body := text(t, c.do("GET", "/account/passkeys", "", "X-CSRF-Token", csrf)); strings.TrimSpace(body) != "[]" {
		t.Fatalf("empty list: %s", body)
	}

	// the name: 1 to 60 characters
	for _, name := range []string{"", "   ", strings.Repeat("x", 61)} {
		res := register(t, c, csrf, a, name)
		if res.StatusCode != http.StatusUnprocessableEntity || errorOf(t, res) != msgPasskeyName {
			t.Fatalf("name %q: %d", name, res.StatusCode)
		}
	}

	o := parseOptions(t, text(t, c.do("GET", "/account/passkeys/options", "", "X-CSRF-Token", csrf)))
	body := jsonBody(t, map[string]any{"name": "MacBook", "credential": a.create(o)})
	res := c.do("POST", "/account/passkeys", body, "X-CSRF-Token", csrf)
	wantStatus(t, "add", res, http.StatusCreated)
	var added passkeyOut
	_ = json.Unmarshal([]byte(text(t, res)), &added)
	if added.Name != "MacBook" || added.Authenticator != "iCloud-Schlüsselbund" || added.CreatedAt == 0 || added.LastUsedAt != 0 || added.ID != b64(a.id) {
		t.Fatalf("added: %+v", added)
	}
	// the challenge is single-use
	res = c.do("POST", "/account/passkeys", body, "X-CSRF-Token", csrf)
	if res.StatusCode != http.StatusUnprocessableEntity || errorOf(t, res) != msgChallenge {
		t.Fatalf("second use of the challenge: %d", res.StatusCode)
	}
	// the same passkey again: in excludeCredentials, and refused
	o = parseOptions(t, text(t, c.do("GET", "/account/passkeys/options", "", "X-CSRF-Token", csrf)))
	if len(o.ExcludeCredentials) != 1 || o.ExcludeCredentials[0].ID != b64(a.id) {
		t.Fatalf("excludeCredentials: %+v", o.ExcludeCredentials)
	}
	res = c.do("POST", "/account/passkeys", jsonBody(t, map[string]any{"name": "Nochmal", "credential": a.create(o)}), "X-CSRF-Token", csrf)
	if res.StatusCode != http.StatusUnprocessableEntity || errorOf(t, res) != msgPasskeyTwice {
		t.Fatalf("same passkey twice: %d", res.StatusCode)
	}
	// a garbled answer
	c.do("GET", "/account/passkeys/options", "", "X-CSRF-Token", csrf)
	if res := c.do("POST", "/account/passkeys", `{"name":"Kaputt","credential":{"id":"x"}}`, "X-CSRF-Token", csrf); res.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("garbled credential: %d", res.StatusCode)
	}

	// signing in with it, with "Angemeldet bleiben"
	p := newClient(t, e.u)
	res = passkeyLogin(t, p, a, true)
	wantStatus(t, "passkey login", res, 200)
	if body := text(t, res); !strings.Contains(body, `"redirect":"/"`) {
		t.Fatalf("login answer: %s", body)
	}
	s := p.cookies[sessionCookie]
	if s == nil || s.MaxAge != int(rememberFor/time.Second) || !s.HttpOnly || s.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie: %+v", s)
	}
	if p.cookies[loginCookie] != nil {
		t.Fatal("login cookie left")
	}
	pcsrf := find(t, metaToken, text(t, p.do("GET", "/", "")))
	var list []passkeyOut
	_ = json.Unmarshal([]byte(text(t, p.do("GET", "/account/passkeys", "", "X-CSRF-Token", pcsrf))), &list)
	if len(list) != 1 || list[0].LastUsedAt == 0 {
		t.Fatalf("list after the login: %+v", list)
	}

	// an answer to another challenge does not sign in, and a challenge works once
	q := newClient(t, e.u)
	token := q.loginPage()
	o = parseOptions(t, text(t, q.do("GET", "/login/passkey/options", "", "X-CSRF-Token", token)))
	other := a.get(options{Challenge: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})
	res = q.do("POST", "/login/passkey", jsonBody(t, map[string]any{"credential": other}), "X-CSRF-Token", token)
	if res.StatusCode != http.StatusUnprocessableEntity || errorOf(t, res) != msgPasskeyInvalid {
		t.Fatalf("answer to another challenge: %d", res.StatusCode)
	}
	res = q.do("POST", "/login/passkey", jsonBody(t, map[string]any{"credential": a.get(o)}), "X-CSRF-Token", token)
	if res.StatusCode != http.StatusUnprocessableEntity || errorOf(t, res) != msgChallenge {
		t.Fatalf("challenge used twice: %d", res.StatusCode)
	}
	if q.cookies[sessionCookie] != nil {
		t.Fatal("session without a valid passkey")
	}

	// a cloned passkey (its counter goes back) is refused
	clone := *a
	clone.count = 0
	if res := passkeyLogin(t, newClient(t, e.u), &clone, false); res.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("counter going back: %d", res.StatusCode)
	}

	// removing: a passkey login does not confirm the password → 423, then /account/confirm
	del := "/account/passkeys/" + list[0].ID
	if res := p.do("DELETE", del, "", "X-CSRF-Token", pcsrf); res.StatusCode != http.StatusLocked {
		t.Fatalf("remove without confirming: %d", res.StatusCode)
	}
	if res := p.do("GET", "/account/passkeys/options", "", "X-CSRF-Token", pcsrf); res.StatusCode != http.StatusLocked {
		t.Fatalf("add without confirming: %d", res.StatusCode)
	}
	res = p.do("POST", "/account/confirm", `{"password":"falsch"}`, "X-CSRF-Token", pcsrf)
	if res.StatusCode != http.StatusUnprocessableEntity || errorOf(t, res) != msgPasswordWrong {
		t.Fatalf("wrong password: %d", res.StatusCode)
	}
	wantStatus(t, "confirm", p.do("POST", "/account/confirm", jsonBody(t, map[string]string{"password": password}), "X-CSRF-Token", pcsrf), http.StatusNoContent)
	wantStatus(t, "remove", p.do("DELETE", del, "", "X-CSRF-Token", pcsrf), http.StatusNoContent)
	if res := p.do("DELETE", del, "", "X-CSRF-Token", pcsrf); res.StatusCode != http.StatusNotFound {
		t.Fatalf("remove twice: %d", res.StatusCode)
	}
	if body := text(t, p.do("GET", "/account/passkeys", "", "X-CSRF-Token", pcsrf)); strings.TrimSpace(body) != "[]" {
		t.Fatalf("list after removing: %s", body)
	}
	// and the removed passkey no longer signs in
	if res := passkeyLogin(t, newClient(t, e.u), a, false); res.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("removed passkey: %d", res.StatusCode)
	}

	// nothing secret in the database: no challenge, no password
	raw := dumpUI(t, e.st)
	if strings.Contains(raw, o.Challenge) || strings.Contains(raw, password) {
		t.Fatal("challenge or password in the database")
	}
}

func TestPasskeyChallengeExpires(t *testing.T) {
	e := newPasskeyEnv(t, uiURL)
	c := newClient(t, e.u)
	csrf := c.login("admin", password)
	a := newAuthenticator(t)
	wantStatus(t, "add", register(t, c, csrf, a, "MacBook"), http.StatusCreated)

	// registration: 5 minutes
	o := parseOptions(t, text(t, c.do("GET", "/account/passkeys/options", "", "X-CSRF-Token", csrf)))
	e.clock.add(challengeTTL + time.Second)
	res := c.do("POST", "/account/passkeys", jsonBody(t, map[string]any{"name": "Später", "credential": newAuthenticator(t).create(o)}), "X-CSRF-Token", csrf)
	if res.StatusCode != http.StatusUnprocessableEntity || errorOf(t, res) != msgChallenge {
		t.Fatalf("old registration challenge: %d", res.StatusCode)
	}

	// login: 5 minutes
	p := newClient(t, e.u)
	token := p.loginPage()
	o = parseOptions(t, text(t, p.do("GET", "/login/passkey/options", "", "X-CSRF-Token", token)))
	e.clock.add(challengeTTL + time.Second)
	res = p.do("POST", "/login/passkey", jsonBody(t, map[string]any{"credential": a.get(o)}), "X-CSRF-Token", token)
	if res.StatusCode != http.StatusUnprocessableEntity || errorOf(t, res) != msgChallenge {
		t.Fatalf("old login challenge: %d", res.StatusCode)
	}
}

func TestConfirmLastsFifteenMinutes(t *testing.T) {
	e := newPasskeyEnv(t, uiURL)
	c := newClient(t, e.u)
	csrf := c.login("admin", password)
	wantStatus(t, "within 15 minutes", c.do("GET", "/account/passkeys/options", "", "X-CSRF-Token", csrf), 200)
	e.clock.add(confirmFor + time.Second)
	if res := c.do("GET", "/account/passkeys/options", "", "X-CSRF-Token", csrf); res.StatusCode != http.StatusLocked || errorOf(t, res) != msgConfirmFirst {
		t.Fatalf("after 15 minutes: %d", res.StatusCode)
	}
	wantStatus(t, "confirm", c.do("POST", "/account/confirm", jsonBody(t, map[string]string{"password": password}), "X-CSRF-Token", csrf), http.StatusNoContent)
	wantStatus(t, "after confirming", c.do("GET", "/account/passkeys/options", "", "X-CSRF-Token", csrf), 200)

	// /account/confirm is rate-limited
	for i := 0; i < loginMaxAttempts; i++ {
		c.do("POST", "/account/confirm", `{"password":"falsch"}`, "X-CSRF-Token", csrf)
	}
	if res := c.do("POST", "/account/confirm", jsonBody(t, map[string]string{"password": password}), "X-CSRF-Token", csrf); res.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("confirm after %d failures: %d", loginMaxAttempts, res.StatusCode)
	}
}

func TestPasskeyLoginLimit(t *testing.T) {
	e := newPasskeyEnv(t, uiURL)
	c := newClient(t, e.u)
	csrf := c.login("admin", password)
	a := newAuthenticator(t)
	wantStatus(t, "add", register(t, c, csrf, a, "MacBook"), http.StatusCreated)

	stranger := newAuthenticator(t)
	stranger.user = a.user
	for i := 0; i < loginMaxAttempts; i++ {
		if res := passkeyLogin(t, newClient(t, e.u), stranger, false); res.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("unknown passkey %d: %d", i+1, res.StatusCode)
		}
	}
	// now even the right passkey waits (same client address)
	if res := passkeyLogin(t, newClient(t, e.u), a, false); res.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("after %d failures: %d", loginMaxAttempts, res.StatusCode)
	}
}

func TestRememberMe(t *testing.T) {
	e := newPasskeyEnv(t, uiURL)
	short := newClient(t, e.u)
	short.login("admin", password)
	if ck := short.cookies[sessionCookie]; ck == nil || ck.MaxAge != 0 {
		t.Fatalf("without remember: %+v", ck)
	}

	long := newClient(t, e.u)
	token := long.loginPage()
	res := long.do("POST", "/login", form("csrf_token", token, "username", "admin", "password", password, "remember", "1"))
	wantStatus(t, "login with remember", res, http.StatusSeeOther)
	if ck := long.cookies[sessionCookie]; ck == nil || ck.MaxAge != int(rememberFor/time.Second) {
		t.Fatalf("with remember: %+v", ck)
	}

	// a restart keeps the remembered session, not the other one
	u2 := e.restart(Config{Password: password})
	long.h, short.h = u2, u2
	if res := long.do("GET", "/eintraege", ""); res.StatusCode != 200 {
		t.Fatalf("remembered session after a restart: %d", res.StatusCode)
	}
	if res := short.do("GET", "/eintraege", ""); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("browser session after a restart: %d", res.StatusCode)
	}
	// after a restart the password has to be confirmed again for passkey changes
	csrf := find(t, metaToken, text(t, long.do("GET", "/", "")))
	if res := long.do("GET", "/account/passkeys/options", "", "X-CSRF-Token", csrf); res.StatusCode != http.StatusLocked {
		t.Fatalf("restored session confirmed: %d", res.StatusCode)
	}

	// 30 days, also while used
	e.clock.add(rememberFor - time.Hour)
	if res := long.do("GET", "/", ""); res.StatusCode != 200 {
		t.Fatalf("after 29 days: %d", res.StatusCode)
	}
	e.clock.add(2 * time.Hour)
	if res := long.do("GET", "/", ""); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("after 30 days: %d", res.StatusCode)
	}
}

func TestRememberedSessionsEndWithANewPassword(t *testing.T) {
	e := newPasskeyEnv(t, uiURL)
	c := newClient(t, e.u)
	token := c.loginPage()
	c.do("POST", "/login", form("csrf_token", token, "username", "admin", "password", password, "remember", "1"))
	cookie := c.cookies[sessionCookie].Value
	c.h = e.restart(Config{Password: "ein-anderes-passwort"})
	if res := c.do("GET", "/", ""); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("remembered session after a password change: %d", res.StatusCode)
	}
	// the database holds only hashes: no cookie value
	if raw, _ := os.ReadFile(e.file); strings.Contains(string(raw), cookie) {
		t.Fatal("session cookie in the session file")
	}
}

// The nightly update restarts the container: remembered sessions live on in the session file
// (0600, only the SHA-256 of the cookie), the others end; expired ones leave the file.
func TestRememberedSessionSurvivesRestart(t *testing.T) {
	e := newPasskeyEnv(t, "")
	long := newClient(t, e.u)
	token := long.loginPage()
	long.do("POST", "/login", form("csrf_token", token, "username", "admin", "password", password, "remember", "1"))
	cookie := long.cookies[sessionCookie].Value
	short := newClient(t, e.u)
	short.login("admin", password)

	fi, err := os.Stat(e.file)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("session file mode %v, want 0600", fi.Mode().Perm())
	}
	raw, _ := os.ReadFile(e.file)
	var saved savedSessions
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte(cookie))
	if len(saved.Sessions) != 1 || saved.Sessions[0].Hash != hex.EncodeToString(hash[:]) {
		t.Fatalf("saved sessions: %+v", saved.Sessions)
	}
	if strings.Contains(string(raw), cookie) || strings.Contains(string(raw), short.cookies[sessionCookie].Value) || strings.Contains(string(raw), password) {
		t.Fatal("cookie value or password in the session file")
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(e.file), ".ui-sessions.json.*")); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}

	u2 := e.restart(Config{Password: password})
	long.h, short.h = u2, u2
	if res := long.do("GET", "/eintraege", ""); res.StatusCode != 200 {
		t.Fatalf("remembered session after the restart: %d", res.StatusCode)
	}
	if res := short.do("GET", "/eintraege", ""); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("browser session after the restart: %d", res.StatusCode)
	}

	// after 30 days the next start drops it from the file
	e.clock.add(rememberFor + time.Hour)
	e.restart(Config{Password: password})
	raw, _ = os.ReadFile(e.file)
	saved = savedSessions{}
	_ = json.Unmarshal(raw, &saved)
	if len(saved.Sessions) != 0 {
		t.Fatalf("expired session still in the file: %+v", saved.Sessions)
	}
	// and logging out removes it at once
	c := newClient(t, u2)
	token = c.loginPage()
	c.do("POST", "/login", form("csrf_token", token, "username", "admin", "password", password, "remember", "1"))
	csrf := find(t, metaToken, text(t, c.do("GET", "/", "")))
	c.do("POST", "/logout", form("csrf_token", csrf))
	raw, _ = os.ReadFile(e.file)
	saved = savedSessions{}
	_ = json.Unmarshal(raw, &saved)
	if len(saved.Sessions) != 0 {
		t.Fatalf("session in the file after logout: %+v", saved.Sessions)
	}
}

func TestLoginPageOffersPasskeys(t *testing.T) {
	e := newPasskeyEnv(t, uiURL)
	c := newClient(t, e.u)
	body := text(t, c.do("GET", "/login", ""))
	for _, want := range []string{`name="remember" value="1"`, "Angemeldet bleiben", `autocomplete="username"`,
		`x-data="pk95PasskeyLogin"`, "Mit Passkey anmelden", ">oder<"} {
		if !strings.Contains(body, want) {
			t.Errorf("login page without %q", want)
		}
	}
	// the passkey only below the form (Core v1.38.3): no suggestion in the user name field
	field := find(t, regexp.MustCompile(`(<input[^>]*id="username"[^>]*>)`), body)
	if strings.Contains(field, "webauthn") {
		t.Errorf("user name field offers passkeys: %s", field)
	}
	if strings.Contains(body, "data-demo-login") || strings.Contains(body, "pk95-demo-2026") {
		t.Error("demo login hint outside demo mode")
	}
	c.login("admin", password)
	page := text(t, c.do("GET", "/account", ""))
	if strings.Contains(page, "data-demo-banner") {
		t.Error("demo banner outside demo mode")
	}
	for _, want := range []string{`href="/account"`, `x-data="pk95Passkeys"`, "Passkey hinzufügen", "Zur Sicherheit: aktuelles Passwort"} {
		if !strings.Contains(page, want) {
			t.Errorf("/account without %q", want)
		}
	}
}
