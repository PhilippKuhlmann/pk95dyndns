package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"pk95dyndns/internal/config"
	"pk95dyndns/internal/demo"
	"pk95dyndns/internal/netx"
)

// The demo mode as a visitor uses it: log in with the shown login, open every page, ask the
// API what the pages ask, detect the addresses, test an account and the FRITZ!Box, update a
// name by hand and let the scheduler run a check. Nothing may leave the app (the guard counts
// every connection attempt) and nothing may land in the data volume.
func TestDemoModeStaysInside(t *testing.T) {
	defaultTransport := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = defaultTransport; netx.AllowDocumentation = false })

	volume := filepath.Join(t.TempDir(), "volume") // the data volume: must not even be created
	a, err := setup(config.Env{Listen: "127.0.0.1:0", DataDir: volume, UIUser: "admin", Demo: true})
	if err != nil {
		t.Fatal(err)
	}
	if a.guard == nil || a.tmp == "" {
		t.Fatal("demo mode not on")
	}
	tmp := a.tmp
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.eng.Run(ctx); close(done) }()

	srv := httptest.NewServer(a.handler)
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	// the test's own browser: its own transport (http.DefaultTransport now refuses)
	c := &http.Client{Jar: jar, Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	do := func(method, path, body, csrf string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		if strings.HasPrefix(body, "csrf_token=") {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		} else if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}

	// the login page shows the demo login; the shown login works
	status, page := do("GET", "/login", "", "")
	if status != 200 || !strings.Contains(page, "data-demo-login") || !strings.Contains(page, demo.Password) {
		t.Fatalf("login page: %d, demo hint missing", status)
	}
	token := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(page)[1]
	form := url.Values{"csrf_token": {token}, "username": {demo.User}, "password": {demo.Password}}.Encode()
	if status, _ := do("POST", "/login", form, ""); status != http.StatusSeeOther {
		t.Fatalf("demo login: %d", status)
	}

	// every page with the banner
	var csrf string
	for _, p := range []string{"/", "/eintraege", "/konten", "/verlauf", "/einstellungen", "/account"} {
		status, body := do("GET", p, "", "")
		if status != 200 || !strings.Contains(body, "data-demo-banner") {
			t.Fatalf("%s: %d, banner: %v", p, status, strings.Contains(body, "data-demo-banner"))
		}
		csrf = regexp.MustCompile(`<meta name="csrf-token" content="([^"]+)"`).FindStringSubmatch(body)[1]
	}

	getJSON := func(path string, v any) {
		t.Helper()
		status, body := do("GET", "/ui-api"+path, "", csrf)
		if status != 200 {
			t.Fatalf("GET %s: %d %s", path, status, body)
		}
		if err := json.Unmarshal([]byte(body), v); err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
	}

	// Core's demo data
	var dash struct {
		IPv4, IPv6 string
		Entries    struct{ Total, OK int }
	}
	getJSON("/dashboard", &dash)
	if dash.IPv4 != demo.IPv4 || dash.IPv6 != demo.IPv6 || dash.Entries.Total != 6 || dash.Entries.OK != 5 {
		t.Fatalf("dashboard: %+v", dash)
	}
	var accounts []struct{ Name string }
	getJSON("/accounts", &accounts)
	if len(accounts) != 3 || accounts[0].Name != "Cloudflare (muster.example)" {
		t.Fatalf("accounts: %+v", accounts)
	}
	var entries []struct {
		Hostname, State string
		LastIPv6        string `json:"last_ipv6"`
	}
	getJSON("/entries", &entries)
	hosts := map[string]string{}
	for _, e := range entries {
		hosts[e.Hostname] = e.State + " " + e.LastIPv6
	}
	if hosts["home.muster.example"] != "ok 2001:db8:4711:10:5054:ff:fe3c:a160" || hosts["muster-vpn.duckdns.org"] != "disabled " || len(hosts) != 6 {
		t.Fatalf("entries: %v", hosts)
	}
	var hist struct {
		Items []struct{ Kind, Result, Trigger string }
	}
	getJSON("/history?limit=200", &hist)
	if len(hist.Items) != 87 {
		t.Fatalf("history: %d items, want Core's 87", len(hist.Items))
	}

	// what would go outside is answered inside
	status, body := do("POST", "/ui-api/ip/detect", "", csrf)
	if status != 200 || !strings.Contains(body, `"address":"`+demo.IPv4+`"`) || !strings.Contains(body, "interface:eth0") {
		t.Fatalf("detect: %d %s", status, body)
	}
	if status, body := do("POST", "/ui-api/accounts/1/test", "", csrf); status != 200 || !strings.Contains(body, "1 Zone sichtbar") {
		t.Fatalf("account test: %d %s", status, body)
	}
	if status, body := do("POST", "/ui-api/settings/fritzbox/test", "", csrf); status != 200 || !strings.Contains(body, `"ok":true`) {
		t.Fatalf("FRITZ!Box test: %d %s", status, body)
	}
	if status, body := do("GET", "/ui-api/interfaces?iid=::1", "", csrf); status != 200 || !strings.Contains(body, demo.IPv6) {
		t.Fatalf("interfaces: %d %s", status, body)
	}
	// "Jetzt aktualisieren" writes an update to the history, nothing more
	if status, body := do("POST", "/ui-api/entries/1/update", "", csrf); status != http.StatusAccepted {
		t.Fatalf("update: %d %s", status, body)
	}
	for deadline := time.Now().Add(10 * time.Second); ; {
		getJSON("/history?limit=200", &hist)
		if len(hist.Items) == 88 && hist.Items[0].Kind == "update" && hist.Items[0].Result == "ok" && hist.Items[0].Trigger == "manual" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no manual update in the history: %d items, newest %+v", len(hist.Items), hist.Items[0])
		}
		time.Sleep(100 * time.Millisecond)
	}
	// a full check of the scheduler: same addresses, nothing to do
	a.eng.Check(ctx, true)
	getJSON("/dashboard", &dash)
	if dash.IPv4 != demo.IPv4 {
		t.Fatalf("after a check: %+v", dash)
	}

	// passkeys are locked: the list shows none, adding is refused
	if status, body := do("GET", "/account/passkeys", "", csrf); status != 200 || strings.TrimSpace(body) != "[]" {
		t.Fatalf("passkey list: %d %s", status, body)
	}
	for _, r := range []struct{ method, path string }{{"GET", "/account/passkeys/options"}, {"POST", "/account/passkeys"}, {"DELETE", "/account/passkeys/AAAA"}} {
		status, body := do(r.method, r.path, "{}", csrf)
		if status != http.StatusForbidden || !strings.Contains(body, "In der Demo nicht möglich.") {
			t.Fatalf("%s %s: %d %s", r.method, r.path, status, body)
		}
	}

	// nothing went out, nothing in the data volume
	if got := a.guard.Attempts(); len(got) != 0 {
		t.Fatalf("outgoing connections: %v", got)
	}
	if _, err := os.Stat(volume); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("data volume touched: %v", err)
	}

	// and the guard really refuses: a provider request and the default client go nowhere
	if _, err := a.eng.Client().HTTP.Get("https://dyndns.example.com/nic/update"); !errors.Is(err, demo.ErrRefused) {
		t.Fatalf("provider client: %v", err)
	}
	if _, err := http.Get("https://example.com/"); !errors.Is(err, demo.ErrRefused) {
		t.Fatalf("default client: %v", err)
	}
	if n := len(a.guard.Attempts()); n != 2 {
		t.Fatalf("refused connections: %d, want 2", n)
	}

	cancel()
	<-done
	a.close()
	if _, err := os.Stat(tmp); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temporary directory left: %v", err)
	}
}

// Under Core PK95_DEMO changes nothing: the real data directory, no demo login.
func TestDemoIgnoredUnderCore(t *testing.T) {
	dir := t.TempDir()
	a, err := setup(config.Env{Listen: "127.0.0.1:0", DataDir: dir, CoreMode: true, CoreToken: strings.Repeat("x", 32), Demo: true})
	if err != nil {
		t.Fatal(err)
	}
	defer a.close()
	if a.guard != nil || a.tmp != "" {
		t.Fatal("demo mode on under Core")
	}
	if _, err := os.Stat(filepath.Join(dir, "pk95dyndns.db")); err != nil {
		t.Fatalf("database not in the data directory: %v", err)
	}
}
