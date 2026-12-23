package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"pk95dyndns/internal/config"
	"pk95dyndns/internal/demo"
	"pk95dyndns/internal/netx"
)

// The demo mode as a visitor uses it: log in with the shown login, open every page, ask the
// API what the pages ask, detect the addresses, test an account and the FRITZ!Box and let the
// scheduler update a name and run a check. Nothing may leave the app (the guard counts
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

	do, page := visit(t, a)
	if !strings.Contains(page, "data-demo-login") || !strings.Contains(page, demo.Password) {
		t.Fatal("login page: demo hint missing")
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
	// "Jetzt aktualisieren" is refused: it would add to the history everyone sees
	if status, body := do("POST", "/ui-api/entries/1/update", "", csrf); status != http.StatusForbidden || !strings.Contains(body, demo.Refused) {
		t.Fatalf("update: %d %s", status, body)
	}
	// an update by the scheduler (no visitor can cause one) goes to the fake provider
	en, err := a.st.Entry(1)
	if err != nil {
		t.Fatal(err)
	}
	en.ForceUpdate, en.NextAttemptAt = true, 0
	if err := a.st.SaveEntry(en); err != nil {
		t.Fatal(err)
	}
	a.eng.Check(ctx, true)
	getJSON("/history?limit=200", &hist)
	if len(hist.Items) != 88 || hist.Items[0].Kind != "update" || hist.Items[0].Result != "ok" {
		t.Fatalf("no update in the history: %d items, newest %+v", len(hist.Items), hist.Items[0])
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

// doFunc sends a request as the visitor's browser; csrf: the session's token, "" for none.
type doFunc func(method, path, body, csrf string) (int, string)

// visit logs in with the demo login and returns the visitor's browser and the login page.
func visit(t *testing.T, a *app) (doFunc, string) {
	t.Helper()
	srv := httptest.NewServer(a.handler)
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	// the test's own browser: its own transport (http.DefaultTransport now refuses)
	c := &http.Client{Jar: jar, Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	do := func(method, path, body, csrf string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		req.Header.Set("Accept", "text/html,application/json")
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

	status, page := do("GET", "/login", "", "")
	if status != 200 {
		t.Fatalf("login page: %d", status)
	}
	token := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(page)[1]
	form := url.Values{"csrf_token": {token}, "username": {demo.User}, "password": {demo.Password}}.Encode()
	if status, _ := do("POST", "/login", form, ""); status != http.StatusSeeOther {
		t.Fatalf("demo login: %d", status)
	}
	return do, page
}

// csrfOf reads the session's CSRF token from a page.
func csrfOf(t *testing.T, do doFunc) string {
	t.Helper()
	_, body := do("GET", "/", "", "")
	m := regexp.MustCompile(`<meta name="csrf-token" content="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no CSRF token: not logged in")
	}
	return m[1]
}

// startDemo builds the app in demo mode, without the scheduler: nothing but requests changes data.
func startDemo(t *testing.T) *app {
	t.Helper()
	defaultTransport, defaultResolver := http.DefaultTransport, net.DefaultResolver
	a, err := setup(config.Env{Listen: "127.0.0.1:0", DataDir: filepath.Join(t.TempDir(), "volume"), Demo: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		a.close()
		http.DefaultTransport, net.DefaultResolver = defaultTransport, defaultResolver
		netx.AllowDocumentation = false
	})
	return a
}

// dump returns the content of every table of the demo's database.
func dump(t *testing.T, a *app) string {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(a.tmp, "pk95dyndns.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	query := func(q string) (out [][]any) {
		rows, err := db.Query(q)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		cols, _ := rows.Columns()
		for rows.Next() {
			row, ptr := make([]any, len(cols)), make([]any, len(cols))
			for i := range row {
				ptr[i] = &row[i]
			}
			if err := rows.Scan(ptr...); err != nil {
				t.Fatal(err)
			}
			out = append(out, row)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	var b strings.Builder
	tables := query(`SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name`)
	for _, table := range tables {
		fmt.Fprintf(&b, "%v\n", table[0])
		for _, row := range query(fmt.Sprintf(`SELECT * FROM "%v"`, table[0])) {
			fmt.Fprintf(&b, "  %q\n", row)
		}
	}
	if !strings.Contains(b.String(), "home.muster.example") {
		t.Fatal("dump without the demo's data")
	}
	return b.String()
}

// requests turns a pattern of the route table into requests ("METHOD /path"), an API route also
// as the interface calls it (/ui-api/). A pattern without a method takes every method.
func requests(pattern string) (out []string) {
	method, path, ok := strings.Cut(pattern, " ")
	methods := []string{method}
	if !ok {
		path, methods = pattern, []string{"GET", "POST", "PUT", "PATCH", "DELETE"}
	}
	path = strings.ReplaceAll(regexp.MustCompile(`\{[a-z]+\}`).ReplaceAllString(path, "1"), "{$}", "")
	for _, m := range methods {
		out = append(out, m+" "+path)
		if rest, ok := strings.CutPrefix(path, "/api/"); ok {
			out = append(out, m+" /ui-api/"+rest)
		}
	}
	return out
}

// The demo is read-only: every route of the app that is not a GET and not on the allow-list
// answers 403 and changes nothing. A new route is in the table and thus in this test.
func TestDemoRefusesEveryWrite(t *testing.T) {
	a := startDemo(t)
	do, _ := visit(t, a)
	csrf := csrfOf(t, do)
	allowed := map[string]bool{}
	for _, p := range demo.AllowedWrites {
		for _, r := range requests(p) {
			allowed[r] = true
		}
	}
	before := dump(t, a)
	refused := map[string]bool{}
	for _, pattern := range a.routes {
		for _, r := range requests(pattern) {
			method, path, _ := strings.Cut(r, " ")
			if method == "GET" || allowed[r] {
				continue
			}
			status, body := do(method, path, "{}", csrf)
			if status != http.StatusForbidden || strings.TrimSpace(body) != `{"error":"In der Demo nicht möglich."}` {
				t.Errorf("%s: %d %s", r, status, body)
			}
			refused[r] = true
		}
	}
	// the walk saw the routes that matter
	for _, r := range []string{"POST /ui-api/accounts", "PUT /ui-api/accounts/1", "DELETE /ui-api/accounts/1", "POST /ui-api/entries",
		"PUT /ui-api/entries/1", "DELETE /ui-api/entries/1", "POST /ui-api/entries/1/update", "POST /ui-api/entries/1/reset",
		"DELETE /ui-api/history", "PUT /ui-api/settings", "PUT /api/settings", "POST /core/backup/prepare", "POST /account/passkeys"} {
		if !refused[r] {
			t.Errorf("%s not tested", r)
		}
	}
	// no way around the allow-list
	for _, path := range []string{"/ui-api/entries/1%2Freset/test", "/ui-api/accounts/1%2Ftest", "/ui-api/accounts/1/test/../../../entries/1/reset", "/ui-api/new"} {
		if status, body := do("POST", path, "", csrf); status != http.StatusForbidden || !strings.Contains(body, demo.Refused) {
			t.Errorf("POST %s: %d %s", path, status, body)
		}
	}
	if after := dump(t, a); after != before {
		t.Errorf("data changed:\n%s\n---\n%s", before, after)
	}
}

// What the demo allows works and changes nothing: the allow-listed requests and every GET.
func TestDemoAllowedRoutes(t *testing.T) {
	a := startDemo(t)
	do, _ := visit(t, a) // POST /login
	csrf := csrfOf(t, do)
	before := dump(t, a)

	known := map[string]bool{}
	for _, pattern := range a.routes {
		for _, r := range requests(pattern) {
			known[r] = true
			method, path, _ := strings.Cut(r, " ")
			if method != "GET" {
				continue
			}
			status, body := do("GET", path, "", csrf)
			if status >= 500 || (strings.HasPrefix(path, "/ui-api/") && path != "/ui-api/" && status != 200) {
				t.Errorf("%s: %d %s", r, status, body)
			}
		}
	}

	want := map[string]string{ // pattern → part of the answer
		"POST /login":                         "",
		"POST /ui-api/accounts/{id}/test":     "1 Zone sichtbar",
		"POST /ui-api/settings/fritzbox/test": `"ok":true`,
		"POST /ui-api/ip/detect":              demo.IPv4,
		"POST /logout":                        "",
	}
	for _, pattern := range demo.AllowedWrites {
		part, ok := want[pattern]
		if !ok {
			t.Errorf("%s is allowed but not tested here", pattern)
			continue
		}
		r := requests(pattern)[0]
		if !known[r] {
			t.Errorf("%s is allowed but no route of the app", pattern)
		}
		if method, path, _ := strings.Cut(r, " "); part != "" {
			if status, body := do(method, path, "", csrf); status != 200 || !strings.Contains(body, part) {
				t.Errorf("%s: %d %s", pattern, status, body)
			}
		}
	}
	if after := dump(t, a); after != before {
		t.Errorf("data changed:\n%s\n---\n%s", before, after)
	}

	if status, _ := do("POST", "/logout", "csrf_token="+url.QueryEscape(csrf), csrf); status != http.StatusSeeOther {
		t.Errorf("logout: %d", status)
	}
	if status, _ := do("GET", "/ui-api/status", "", ""); status != http.StatusUnauthorized {
		t.Errorf("after the logout: %d", status)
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
	// and writing works
	req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(`{"history_days":30}`))
	req.Header.Set("Authorization", "Bearer "+strings.Repeat("x", 32))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	a.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"history_days":30`) {
		t.Fatalf("settings under Core: %d %s", rec.Code, rec.Body)
	}
}

// PK95_TRUSTED_PROXIES reaches the login limit: one visitor behind the proxy locks out only
// themselves. Under Core the variable changes nothing.
func TestTrustedProxiesSetup(t *testing.T) {
	t.Setenv("PK95_TRUSTED_PROXIES", "192.0.2.10")
	t.Setenv("PK95_UI_PASSWORD", "example-password")
	for _, core := range []bool{false, true} {
		env := config.FromEnv()
		env.DataDir, env.CoreMode, env.CoreToken = t.TempDir(), core, strings.Repeat("x", 32)
		a, err := setup(env)
		if err != nil {
			t.Fatal(err)
		}
		defer a.close()
		login := func(password, visitor string) int {
			send := func(r *http.Request) *http.Response {
				r.RemoteAddr = "192.0.2.10:50000"
				r.Header.Set("X-Forwarded-For", visitor)
				rec := httptest.NewRecorder()
				a.handler.ServeHTTP(rec, r)
				return rec.Result()
			}
			cookie := send(httptest.NewRequest("GET", "/login", nil)).Cookies()[0]
			r := httptest.NewRequest("POST", "/login", strings.NewReader(url.Values{
				"csrf_token": {cookie.Value}, "username": {"admin"}, "password": {password}}.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.AddCookie(cookie)
			return send(r).StatusCode
		}
		var wg sync.WaitGroup // at once: every failure waits 800 ms
		for range 8 {
			wg.Go(func() { login("falsch", "203.0.113.7") })
		}
		wg.Wait()
		if got := login("example-password", "203.0.113.7"); got != http.StatusTooManyRequests {
			t.Errorf("core %v, the visitor with 8 failures: %d", core, got)
		}
		want := http.StatusSeeOther
		if core {
			want = http.StatusTooManyRequests // as before: all share the proxy's address
		}
		if got := login("example-password", "203.0.113.8"); got != want {
			t.Errorf("core %v, another visitor: %d, want %d", core, got, want)
		}
	}
}

// TestDesignOnly: every page of the web interface, the login and an error page use PK95 Design
// alone, here with the demo's data (tables, dialogs, filled settings): nothing of the old kit
// (pk95.css, pk95.js, icons.json, Tailwind classes, Alpine), no colour as a hex value, and no
// stored secret of an account or the FRITZ!Box in any page.
func TestDesignOnly(t *testing.T) {
	a := startDemo(t)
	do, login := visit(t, a)
	pages := map[string]string{"/login": login}
	for _, p := range []string{"/", "/eintraege", "/eintraege?state=ok", "/konten", "/verlauf", "/verlauf?art=update", "/einstellungen", "/account"} {
		status, body := do("GET", p, "", "")
		if status != http.StatusOK || !strings.Contains(body, "data-page") {
			t.Fatalf("%s: %d", p, status)
		}
		pages[p] = body
	}
	_, pages["404"] = do("GET", "/gibt-es-nicht", "", "")
	if !strings.Contains(pages["/eintraege"], `id="entries"`) || !strings.Contains(pages["/konten"], `id="accounts"`) ||
		!strings.Contains(pages["/verlauf"], `id="history"`) {
		t.Fatal("the demo's tables are missing")
	}

	classes := regexp.MustCompile(`class="([^"]*)"`)
	alpine := regexp.MustCompile(`\s(x-[a-z]+|:[a-z-]+|@[a-z]+)=|Alpine`)
	hex := regexp.MustCompile(`#[0-9a-fA-F]{3}(?:[0-9a-fA-F]{3}(?:[0-9a-fA-F]{2})?)?\b`)
	for p, page := range pages {
		for _, m := range classes.FindAllStringSubmatch(page, -1) {
			for _, cl := range strings.Fields(m[1]) {
				// pk-: the design's blocks; dd-: static/dyndns.css; red: a red entry of pk-menu
				if !strings.HasPrefix(cl, "pk-") && !strings.HasPrefix(cl, "dd-") && cl != "pk" && cl != "red" {
					t.Errorf("%s: class %q is not from PK95 Design", p, cl)
				}
			}
		}
		if m := alpine.FindString(page); m != "" {
			t.Errorf("%s: Alpine is back: %q", p, m)
		}
		if m := hex.FindString(page); m != "" {
			t.Errorf("%s: a colour as hex value: %q", p, m)
		}
		for _, old := range []string{"pk95.css", "pk95.js", "icons.json", "/static/app.js"} {
			if strings.Contains(page, old) {
				t.Errorf("%s still links %s", p, old)
			}
		}
		for _, secret := range []string{"demo-cloudflare-token", "demo-desec-token", "demo-duckdns-token", "demo-fritzbox-password"} {
			if strings.Contains(page, secret) {
				t.Errorf("%s shows a stored secret", p)
			}
		}
	}
	for _, f := range []string{"/static/dyndns.css", "/static/dyndns.js"} {
		status, body := do("GET", f, "", "")
		if status != http.StatusOK {
			t.Fatalf("%s: %d", f, status)
		}
		if m := hex.FindString(body); m != "" {
			t.Errorf("%s: a colour as hex value: %q", f, m)
		}
		if strings.Contains(body, "Alpine") || strings.Contains(body, "x-data") {
			t.Errorf("%s still uses Alpine", f)
		}
	}
	for _, old := range []string{"/ui/pk95.css", "/ui/pk95.js", "/ui/icons.json"} {
		if status, _ := do("GET", old, "", ""); status != http.StatusNotFound {
			t.Errorf("%s of the old kit is still there: %d", old, status)
		}
	}
}
