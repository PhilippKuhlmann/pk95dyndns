package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"pk95dyndns/internal/engine"
	"pk95dyndns/internal/ipdetect"
	"pk95dyndns/internal/provider"
	"pk95dyndns/internal/secrets"
	"pk95dyndns/internal/store"
)

const (
	token    = "test-token-0123456789abcdef0123456789"
	sentinel = "sentinel-secret-5d1e8b"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type env struct {
	t    *testing.T
	api  *API
	st   *store.Store
	eng  *engine.Engine
	now  time.Time
	logs *syncBuf
	seen strings.Builder // every response body
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, now: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC), logs: &syncBuf{}}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })
	box, _ := secrets.NewBox(bytes.Repeat([]byte{5}, 32))
	var err error
	e.st, err = store.Open(filepath.Join(t.TempDir(), "t.db"), box)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.st.Close() })
	det := ipdetect.New("test")
	e.eng, err = engine.New(engine.Options{Store: e.st, Providers: provider.Registry(nil), Client: provider.NewClient("test"),
		Detector: det, Now: func() time.Time { return e.now }})
	if err != nil {
		t.Fatal(err)
	}
	e.api = New(Deps{Version: "1.0.0-test", CoreMode: true, Token: token, Store: e.st, Engine: e.eng, Detector: det,
		Now: func() time.Time { return e.now }})
	return e
}

type resp struct {
	Status int
	Body   string
	Header http.Header
}

func (r resp) json(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal([]byte(r.Body), v); err != nil {
		t.Fatalf("bad JSON %q: %v", r.Body, err)
	}
}

func (e *env) do(method, path, body string, hdr ...string) resp {
	e.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		if hdr[i+1] == "" {
			req.Header.Del(hdr[i])
		} else {
			req.Header.Set(hdr[i], hdr[i+1])
		}
	}
	w := httptest.NewRecorder()
	e.api.ServeHTTP(w, req)
	e.seen.WriteString(w.Body.String())
	return resp{w.Code, w.Body.String(), w.Header()}
}

func (e *env) mustStatus(r resp, want int) {
	e.t.Helper()
	if r.Status != want {
		e.t.Fatalf("status %d, want %d: %s", r.Status, want, r.Body)
	}
}

func fields(t *testing.T, r resp) map[string]string {
	t.Helper()
	var out struct {
		Error  string            `json:"error"`
		Fields map[string]string `json:"fields"`
	}
	r.json(t, &out)
	if r.Status != 422 || out.Error == "" {
		t.Fatalf("not a field error: %d %s", r.Status, r.Body)
	}
	return out.Fields
}

func TestAuthHealthManifest(t *testing.T) {
	e := newEnv(t)
	r := e.do("GET", "/core/health", "", "Authorization", "")
	e.mustStatus(r, 200)
	if !strings.Contains(r.Body, `"ok":true`) || !strings.Contains(r.Body, "1.0.0-test") {
		t.Fatalf("health %s", r.Body)
	}
	for _, h := range []string{"", "Bearer wrong-token-0123456789abcdef0123456789", "Basic " + token, token} {
		r := e.do("GET", "/api/status", "", "Authorization", h)
		if r.Status != 401 || r.Header.Get("WWW-Authenticate") == "" {
			t.Errorf("auth %q: %d", h, r.Status)
		}
	}
	r = e.do("GET", "/core/manifest", "")
	e.mustStatus(r, 200)
	var m Manifest
	r.json(t, &m)
	if m.ID != "dyndns" || m.Protocol != 1 || len(m.Events) != 7 {
		t.Fatalf("manifest %+v", m)
	}
	var icons []string
	for _, it := range m.Menu {
		icons = append(icons, it.Icon)
	}
	if strings.Join(icons, ",") != "globe,list,key,clock,cog" {
		t.Fatalf("menu icons %v", icons)
	}
	if r.Header.Get("Cache-Control") != "no-store" {
		t.Error("no Cache-Control")
	}
	e.mustStatus(e.do("POST", "/core/backup/prepare", ""), 204)
	if !e.eng.Status().Paused {
		t.Error("backup prepare did not pause")
	}
	e.mustStatus(e.do("POST", "/core/backup/prepare", `{"x":1}`), 400)
	e.mustStatus(e.do("GET", "/api/nothing", ""), 404)
}

func TestShortTokenRefusesEverything(t *testing.T) {
	e := newEnv(t)
	short := New(Deps{Version: "x", Token: "short", Store: e.st, Engine: e.eng})
	req := httptest.NewRequest("GET", "/api/status", nil)
	req.Header.Set("Authorization", "Bearer short")
	w := httptest.NewRecorder()
	short.ServeHTTP(w, req)
	if w.Code != 401 {
		t.Fatalf("short token accepted: %d", w.Code)
	}
}

func TestBodyRules(t *testing.T) {
	e := newEnv(t)
	e.mustStatus(e.do("POST", "/api/accounts", `{"name":"x"}`, "Content-Type", "text/plain"), 415)
	e.mustStatus(e.do("POST", "/api/accounts", `{"name":`), 400)
	e.mustStatus(e.do("POST", "/api/accounts", ""), 400)
	big := `{"name":"` + strings.Repeat("a", 1<<20) + `"}`
	e.mustStatus(e.do("POST", "/api/accounts", big), 413)
	f := fields(t, e.do("POST", "/api/accounts", `{"name":5}`))
	if f["name"] == "" {
		t.Errorf("type error field: %v", f)
	}
}

func createAccount(t *testing.T, e *env, body string) accountOut {
	t.Helper()
	r := e.do("POST", "/api/accounts", body)
	e.mustStatus(r, 201)
	var a accountOut
	r.json(t, &a)
	return a
}

func TestAccountsWriteOnlySecrets(t *testing.T) {
	e := newEnv(t)
	f := fields(t, e.do("POST", "/api/accounts", `{"name":"","provider":"cloudflare","secrets":{}}`))
	if f["name"] == "" || f["secrets.token"] == "" {
		t.Fatalf("fields %v", f)
	}
	f = fields(t, e.do("POST", "/api/accounts", `{"name":"A","provider":"nope"}`))
	if f["provider"] == "" {
		t.Fatalf("fields %v", f)
	}
	a := createAccount(t, e, `{"name":"Home","provider":"spdyn","config":{"username":""},"secrets":{"password":"`+sentinel+`"}}`)
	if !a.Secrets["password"].Set || a.State != "ok" {
		t.Fatalf("created %+v", a)
	}
	fields(t, e.do("POST", "/api/accounts", `{"name":"Home","provider":"spdyn","secrets":{"password":"x"}}`)) // duplicate name

	// Keep: the {"set":true} marker from GET.
	r := e.do("PUT", "/api/accounts/1", `{"name":"Home 2","secrets":{"password":{"set":true}}}`)
	e.mustStatus(r, 200)
	acc, _ := e.st.Account(1)
	if acc.Secrets["password"] != sentinel || acc.Name != "Home 2" {
		t.Fatalf("secret lost: %+v", acc.Name)
	}
	// Provider is immutable.
	if f := fields(t, e.do("PUT", "/api/accounts/1", `{"provider":"strato"}`)); f["provider"] == "" {
		t.Fatalf("provider change: %v", f)
	}
	// null clears a required secret: refused.
	if f := fields(t, e.do("PUT", "/api/accounts/1", `{"secrets":{"password":null}}`)); f["secrets.password"] == "" {
		t.Fatalf("clear required: %v", f)
	}
	e.mustStatus(e.do("GET", "/api/accounts/99", ""), 404)
	e.mustStatus(e.do("GET", "/api/accounts/abc", ""), 404)

	// Test without a network: dynDNS2 providers can only be checked with an update.
	r = e.do("POST", "/api/accounts/1/test", "")
	e.mustStatus(r, 200)
	e.mustStatus(e.do("POST", "/api/accounts/1/test", ""), 429)

	// Delete is refused while entries use the account.
	e.mustStatus(e.do("POST", "/api/entries", `{"hostname":"home.example.com","account_id":1}`), 201)
	r = e.do("DELETE", "/api/accounts/1", "")
	e.mustStatus(r, 409)
	if !strings.Contains(r.Body, "von 1 Eintrag verwendet") {
		t.Fatalf("singular: %s", r.Body)
	}
	e.mustStatus(e.do("DELETE", "/api/entries/1", ""), 204)
	e.mustStatus(e.do("DELETE", "/api/accounts/1", ""), 204)
}

func TestCredentialChangeUnblocks(t *testing.T) {
	e := newEnv(t)
	createAccount(t, e, `{"name":"A","provider":"spdyn","secrets":{"password":"old-password"}}`)
	e.mustStatus(e.do("POST", "/api/entries", `{"hostname":"home.example.com","account_id":1}`), 201)
	acc, _ := e.st.Account(1)
	acc.State = "auth_failed"
	if _, err := e.st.SaveAccountRuntime(acc); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.BlockAccountEntries(1, "badauth", "abgelehnt"); err != nil {
		t.Fatal(err)
	}
	e.mustStatus(e.do("POST", "/api/entries/1/update", ""), 409)
	e.mustStatus(e.do("PUT", "/api/accounts/1", `{"secrets":{"password":"new-password"}}`), 200)
	en, _ := e.st.Entry(1)
	if en.State != "pending" || !en.ForceUpdate {
		t.Fatalf("entry not released: %+v", en)
	}
	if a, _ := e.st.Account(1); a.State != "ok" {
		t.Fatalf("account %+v", a.State)
	}
}

func TestEntries(t *testing.T) {
	e := newEnv(t)
	createAccount(t, e, `{"name":"D","provider":"duckdns","secrets":{"token":"tok-123456"}}`)
	createAccount(t, e, `{"name":"S","provider":"spdyn","secrets":{"password":"pw-123456"}}`)
	f := fields(t, e.do("POST", "/api/entries", `{"hostname":"home.example.com","account_id":1,"ip_version":"ipv6"}`))
	if f["hostname"] == "" || f["ip_version"] == "" {
		t.Fatalf("duckdns rules: %v", f)
	}
	f = fields(t, e.do("POST", "/api/entries", `{"hostname":"bücher.example.com","account_id":2}`))
	if !strings.Contains(f["hostname"], "Punycode") {
		t.Fatalf("punycode: %v", f)
	}
	f = fields(t, e.do("POST", "/api/entries", `{"hostname":"nas.example.com","account_id":2,"ip_version":"both","ipv6_mode":"prefix","ipv6_iid":"2001:db8::1"}`))
	if f["ipv6_iid"] == "" {
		t.Fatalf("iid: %v", f)
	}
	f = fields(t, e.do("POST", "/api/entries", `{"hostname":"x.example.com","account_id":99}`))
	if f["account_id"] == "" {
		t.Fatalf("account: %v", f)
	}
	r := e.do("POST", "/api/entries", `{"hostname":"NAS.Example.com.","account_id":2,"ip_version":"both","ipv6_mode":"prefix","ipv6_iid":"::0211:32ff:fe12:3456"}`)
	e.mustStatus(r, 201)
	var en entryOut
	r.json(t, &en)
	if en.Hostname != "nas.example.com" || en.IPv6IID != "::211:32ff:fe12:3456" || en.State != "pending" || en.Provider != "spdyn" {
		t.Fatalf("entry %+v", en)
	}
	fields(t, e.do("POST", "/api/entries", `{"hostname":"nas.example.com","account_id":2}`)) // duplicate
	r = e.do("PUT", "/api/entries/1", `{"enabled":false}`)
	e.mustStatus(r, 200)
	r.json(t, &en)
	if en.Enabled || en.State != "disabled" || en.IPv6IID != "::211:32ff:fe12:3456" {
		t.Fatalf("partial update: %+v", en)
	}
	e.mustStatus(e.do("POST", "/api/entries/1/update", ""), 409)
	e.mustStatus(e.do("PUT", "/api/entries/1", `{"enabled":true}`), 200)
	e.mustStatus(e.do("POST", "/api/entries/1/update", ""), 202)
	cur, _ := e.st.Entry(1)
	cur.LastAttemptAt = e.now.UnixMilli()
	if err := e.st.SaveEntry(cur); err != nil {
		t.Fatal(err)
	}
	e.mustStatus(e.do("POST", "/api/entries/1/update", ""), 409)
	r = e.do("GET", "/api/entries?state=pending", "")
	e.mustStatus(r, 200)
	var list []entryOut
	r.json(t, &list)
	if len(list) != 1 {
		t.Fatalf("list %+v", list)
	}
	// Cloudflare options: numbers, enums, unknown keys.
	createAccount(t, e, `{"name":"C","provider":"cloudflare","secrets":{"token":"cf-123456"}}`)
	f = fields(t, e.do("POST", "/api/entries", `{"hostname":"cf.example.com","account_id":3,"options":{"ttl":"x","bogus":1}}`))
	if f["options.ttl"] == "" || f["options.bogus"] == "" {
		t.Fatalf("options: %v", f)
	}
	e.mustStatus(e.do("POST", "/api/entries", `{"hostname":"cf.example.com","account_id":3,"options":{"ttl":120,"proxied":"off"}}`), 201)
}

// TestIPv4IgnoresIPv6Fields: Core sends ipv6_mode/ipv6_iid only when ip_version ≠ ipv4; if
// they come anyway with ipv4 they are ignored, not refused.
func TestIPv4IgnoresIPv6Fields(t *testing.T) {
	e := newEnv(t)
	createAccount(t, e, `{"name":"S","provider":"spdyn","secrets":{"password":"pw-123456"}}`)
	e.mustStatus(e.do("POST", "/api/entries", `{"hostname":"a.example.com","account_id":1,"ip_version":"ipv4"}`), 201)
	r := e.do("POST", "/api/entries", `{"hostname":"b.example.com","account_id":1,"ip_version":"ipv4","ipv6_mode":"bogus","ipv6_iid":"nonsense"}`)
	e.mustStatus(r, 201)
	var en entryOut
	r.json(t, &en)
	if en.IPv6Mode != "host" || en.IPv6IID != "" {
		t.Fatalf("ipv6 fields kept: %+v", en)
	}
	// Switching an entry with a prefix IID to ipv4 drops the IID.
	e.mustStatus(e.do("POST", "/api/entries", `{"hostname":"c.example.com","account_id":1,"ip_version":"both","ipv6_mode":"prefix","ipv6_iid":"::1:2:3:4"}`), 201)
	r = e.do("PUT", "/api/entries/3", `{"ip_version":"ipv4"}`)
	e.mustStatus(r, 200)
	r.json(t, &en)
	if en.IPv6Mode != "host" || en.IPv6IID != "" {
		t.Fatalf("switch to ipv4: %+v", en)
	}
}

func TestSettings(t *testing.T) {
	e := newEnv(t)
	r := e.do("GET", "/api/settings", "")
	e.mustStatus(r, 200)
	if !strings.Contains(r.Body, `"password":{"set":false}`) {
		t.Fatalf("settings %s", r.Body)
	}
	r = e.do("PUT", "/api/settings", `{"check_interval_minutes":10,"fritzbox":{"mode":"tr064","username":"admin","password":"`+sentinel+`"}}`)
	e.mustStatus(r, 200)
	if strings.Contains(r.Body, sentinel) || !strings.Contains(r.Body, `"password":{"set":true}`) || !strings.Contains(r.Body, `"check_interval_minutes":10`) {
		t.Fatalf("put %s", r.Body)
	}
	s, _ := e.eng.Settings()
	if s.CheckIntervalMinutes != 10 || s.ForceUpdateDays != 7 || s.FritzBox.Mode != "tr064" {
		t.Fatalf("merge: %+v", s)
	}
	if pw, _ := e.st.GetSecret("fritzbox_password"); pw != sentinel {
		t.Fatal("password not stored")
	}
	f := fields(t, e.do("PUT", "/api/settings", `{"bogus":1,"fritzbox":{"nope":1}}`))
	if f["bogus"] == "" || f["fritzbox.nope"] == "" {
		t.Fatalf("unknown: %v", f)
	}
	if f := fields(t, e.do("PUT", "/api/settings", `{"check_interval_minutes":"x"}`)); f["check_interval_minutes"] == "" {
		t.Fatalf("type: %v", f)
	}
}

func TestHistoryAndStatus(t *testing.T) {
	e := newEnv(t)
	for i := range 5 {
		if err := e.st.AddHistory(&store.HistoryItem{At: int64(1000 + i), Kind: "update", Result: "ok", Code: "good"}); err != nil {
			t.Fatal(err)
		}
	}
	r := e.do("GET", "/api/history?limit=2", "")
	e.mustStatus(r, 200)
	var h struct {
		Items      []store.HistoryItem `json:"items"`
		NextBefore *int64              `json:"next_before"`
	}
	r.json(t, &h)
	if len(h.Items) != 2 || h.Items[0].At != 1004 || h.NextBefore == nil {
		t.Fatalf("history %+v", h)
	}
	e.mustStatus(e.do("GET", "/api/history?limit=0", ""), 422)
	e.mustStatus(e.do("DELETE", "/api/history", ""), 204)
	for _, p := range []string{"/api/status", "/api/dashboard", "/api/ip", "/api/providers", "/api/accounts", "/api/entries"} {
		e.mustStatus(e.do("GET", p, ""), 200)
	}
}

// TestSentinelSecretNeverLeaves stores a secret through the API and then looks for it in
// every answer, the log and the database file.
func TestSentinelSecretNeverLeaves(t *testing.T) {
	e := newEnv(t)
	createAccount(t, e, `{"name":"Leak","provider":"dyndns2","config":{"server":"https://dyndns.example.com/nic/update","username":"u"},"secrets":{"password":"`+sentinel+`"}}`)
	e.mustStatus(e.do("POST", "/api/entries", `{"hostname":"leak.example.com","account_id":1}`), 201)
	e.do("PUT", "/api/settings", `{"fritzbox":{"password":"`+sentinel+`-fb"}}`)
	for _, p := range []string{"/api/accounts", "/api/accounts/1", "/api/entries", "/api/entries/1", "/api/status",
		"/api/dashboard", "/api/settings", "/api/history", "/api/providers", "/core/manifest"} {
		e.mustStatus(e.do("GET", p, ""), 200)
	}
	e.do("POST", "/api/accounts/1/test", "")
	if strings.Contains(e.seen.String(), sentinel) {
		t.Fatal("secret in an API answer")
	}
	if strings.Contains(e.logs.String(), sentinel) {
		t.Fatal("secret in the log")
	}
	dump, err := e.st.RawDump()
	if err != nil || strings.Contains(dump, sentinel) {
		t.Fatalf("secret in the database: %v", err)
	}
	if e.eng.Redactor().Redact("x "+sentinel+" y") != "x *** y" {
		t.Fatal("secret not registered with the redactor")
	}
}

// When the DNS check stopped repeating an address, the status says why.
func TestDNSDiffersWarning(t *testing.T) {
	e := newEnv(t)
	createAccount(t, e, `{"name":"Test","provider":"dyndns2","config":{"server":"https://dyndns.example.com/nic/update","username":"u"},"secrets":{"password":"example-password"}}`)
	e.mustStatus(e.do("POST", "/api/entries", `{"hostname":"home.example.com","account_id":1}`), 201)
	en, err := e.st.Entry(1)
	if err != nil {
		t.Fatal(err)
	}
	en.State = "ok"
	if saved, err := e.st.SaveEntryRuntime(en); err != nil || !saved {
		t.Fatal(err)
	}
	warnings := func() string {
		var out struct{ Warnings []warning }
		r := e.do("GET", "/api/status", "")
		e.mustStatus(r, 200)
		r.json(t, &out)
		return fmt.Sprint(out.Warnings)
	}
	if w := warnings(); strings.Contains(w, "dns_differs") {
		t.Fatalf("warning without a hold: %s", w)
	}
	if err := e.st.SetJSON("dns_repeats", map[int64]any{1: map[string]any{"target": "203.0.113.10|", "repeats": 2, "held": true}}); err != nil {
		t.Fatal(err)
	}
	if e.eng, err = engine.New(engine.Options{Store: e.st, Providers: provider.Registry(nil), Client: provider.NewClient("test"),
		Detector: ipdetect.New("test"), Now: func() time.Time { return e.now }}); err != nil {
		t.Fatal(err)
	}
	e.api.d.Engine = e.eng
	if w := warnings(); !strings.Contains(w, "dns_differs") || !strings.Contains(w, "home.example.com") {
		t.Fatalf("no warning: %s", w)
	}
}
