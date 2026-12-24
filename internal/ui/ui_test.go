package ui

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"pk95dyndns/internal/api"
	"pk95dyndns/internal/engine"
	"pk95dyndns/internal/ipdetect"
	"pk95dyndns/internal/provider"
	"pk95dyndns/internal/secrets"
	"pk95dyndns/internal/store"
)

const (
	apiToken = "abcdefabcdefabcdefabcdefabcdef0123456789"
	password = "beispiel-passwort-42"
)

// newAPI: the real API with a store in a temp dir, as main builds it.
func newAPI(t *testing.T) http.Handler {
	t.Helper()
	h, _ := newBackend(t)
	return h
}

// newBackend: the API and its store (the interface keeps passkeys and sessions there).
func newBackend(t *testing.T) (http.Handler, *store.Store) {
	t.Helper()
	box, _ := secrets.NewBox(bytes.Repeat([]byte{7}, 32))
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"), box)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	det := ipdetect.New("test")
	eng, err := engine.New(engine.Options{Store: st, Providers: provider.Registry(nil), Client: provider.NewClient("test"), Detector: det})
	if err != nil {
		t.Fatal(err)
	}
	return api.New(api.Deps{Version: "1.1.0-test", Token: apiToken, Store: st, Engine: eng, Detector: det}), st
}

func newUI(t *testing.T, c Config) *UI {
	t.Helper()
	return newUIOn(t, c, newAPI(t))
}

func newUIOn(t *testing.T, c Config, next http.Handler) *UI {
	t.Helper()
	c.Version = "1.1.0-test"
	c.Sleep = func(time.Duration) {}
	u, err := New(c, next)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// client: a browser with cookies against the handler.
type client struct {
	t       *testing.T
	h       http.Handler
	cookies map[string]*http.Cookie
}

func newClient(t *testing.T, h http.Handler) *client {
	return &client{t: t, h: h, cookies: map[string]*http.Cookie{}}
}

func (c *client) do(method, path, body string, hdr ...string) *http.Response {
	c.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = "192.0.2.10:50000"
	if method == http.MethodPost && strings.HasPrefix(path, "/log") {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	for _, ck := range c.cookies {
		req.AddCookie(ck)
	}
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, req)
	res := w.Result()
	for _, ck := range res.Cookies() {
		if ck.MaxAge < 0 {
			delete(c.cookies, ck.Name)
		} else {
			c.cookies[ck.Name] = ck
		}
	}
	return res
}

func text(t *testing.T, res *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var (
	formToken = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	metaToken = regexp.MustCompile(`<meta name="csrf-token" content="([^"]+)"`)
)

func find(t *testing.T, re *regexp.Regexp, s string) string {
	t.Helper()
	m := re.FindStringSubmatch(s)
	if m == nil {
		t.Fatalf("%s not found in:\n%s", re, s)
	}
	return m[1]
}

func form(kv ...string) string {
	v := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		v.Set(kv[i], kv[i+1])
	}
	return v.Encode()
}

// login: the login form, then the post; returns the page's CSRF token.
func (c *client) login(user, pass string) string {
	c.t.Helper()
	token := find(c.t, formToken, text(c.t, c.do("GET", "/login", "")))
	res := c.do("POST", "/login", form("csrf_token", token, "username", user, "password", pass))
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		c.t.Fatalf("login: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	return find(c.t, metaToken, text(c.t, c.do("GET", "/", "")))
}

func TestOffWithoutPassword(t *testing.T) {
	c := Config{User: "admin"}
	if c.Enabled() {
		t.Fatal("enabled without a password")
	}
	if _, err := New(c, http.NotFoundHandler()); err == nil {
		t.Fatal("New without a password must fail")
	}
	if !(Config{Password: "x"}).Enabled() || !(Config{PasswordHash: "x"}).Enabled() {
		t.Fatal("a password or a hash turns it on")
	}
	if _, err := New(Config{PasswordHash: "kein-hash"}, http.NotFoundHandler()); err == nil {
		t.Fatal("a hash that is not bcrypt must be refused")
	}

	// main keeps the plain API then: no pages, no login, the token as before
	h := newAPI(t)
	for _, p := range []string{"/", "/login", "/eintraege", "/ui/pk95.css", "/ui-api/status"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		if w.Code != http.StatusNotFound {
			t.Errorf("%s without the interface: %d, want 404", p, w.Code)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/status", nil))
	if w.Code != http.StatusUnauthorized {
		t.Errorf("/api/status without a token: %d", w.Code)
	}
}

func TestLogin(t *testing.T) {
	hash, _ := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	for name, cfg := range map[string]Config{
		"password": {Password: password},
		"hash":     {PasswordHash: string(hash)},
		"user":     {User: "Verwalter", Password: password},
	} {
		t.Run(name, func(t *testing.T) {
			u := newUI(t, cfg)
			c := newClient(t, u)
			user := "admin"
			if cfg.User != "" {
				user = "verwalter" // case does not matter
			}

			// pages need a session
			if res := c.do("GET", "/eintraege", ""); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login" {
				t.Fatalf("page without a session: %d %s", res.StatusCode, res.Header.Get("Location"))
			}
			res := c.do("GET", "/login", "")
			body := text(t, res)
			if res.StatusCode != 200 || !strings.Contains(body, "<title>PK95 DynDNS - Anmeldung</title>") {
				t.Fatalf("login page: %d", res.StatusCode)
			}
			ck := c.cookies[loginCookie]
			if ck == nil || !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode {
				t.Fatalf("login cookie: %+v", ck)
			}
			token := find(t, formToken, body)

			// wrong password: 401 with Core's message, no session
			res = c.do("POST", "/login", form("csrf_token", token, "username", user, "password", "falsch"))
			if body := text(t, res); res.StatusCode != http.StatusUnauthorized || !strings.Contains(body, msgWrong) {
				t.Fatalf("wrong password: %d", res.StatusCode)
			}
			if c.cookies[sessionCookie] != nil {
				t.Fatal("session after a wrong password")
			}

			token = find(t, formToken, text(t, c.do("GET", "/login", "")))
			res = c.do("POST", "/login", form("csrf_token", token, "username", user, "password", password))
			if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
				t.Fatalf("login: %d", res.StatusCode)
			}
			s := c.cookies[sessionCookie]
			if s == nil || !s.HttpOnly || s.SameSite != http.SameSiteStrictMode || s.Path != "/" {
				t.Fatalf("session cookie: %+v", s)
			}
			if res := c.do("GET", "/login", ""); res.StatusCode != http.StatusSeeOther {
				t.Fatalf("login page with a session: %d", res.StatusCode)
			}
		})
	}
}

func TestLoginCSRF(t *testing.T) {
	u := newUI(t, Config{Password: password})
	c := newClient(t, u)
	token := find(t, formToken, text(t, c.do("GET", "/login", "")))
	for name, tok := range map[string]string{"missing": "", "wrong": token + "x"} {
		res := c.do("POST", "/login", form("csrf_token", tok, "username", "admin", "password", password))
		if res.StatusCode != http.StatusForbidden || c.cookies[sessionCookie] != nil {
			t.Fatalf("%s token: %d", name, res.StatusCode)
		}
	}
	// without the login cookie the field alone does not count
	delete(c.cookies, loginCookie)
	if res := c.do("POST", "/login", form("csrf_token", token, "username", "admin", "password", password)); res.StatusCode != http.StatusForbidden {
		t.Fatalf("without the cookie: %d", res.StatusCode)
	}
}

func TestLoginLimit(t *testing.T) {
	u := newUI(t, Config{Password: password})
	c := newClient(t, u)
	for i := 0; i < loginMaxAttempts; i++ {
		token := find(t, formToken, text(t, c.do("GET", "/login", "")))
		if res := c.do("POST", "/login", form("csrf_token", token, "username", "admin", "password", "falsch")); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i+1, res.StatusCode)
		}
	}
	// now even the right password waits
	token := find(t, formToken, text(t, c.do("GET", "/login", "")))
	res := c.do("POST", "/login", form("csrf_token", token, "username", "admin", "password", password))
	// the 429 page of PK95 Design, its button counts down the wait
	if body := text(t, res); res.StatusCode != http.StatusTooManyRequests || !strings.Contains(body, "Zu viele Versuche") ||
		!strings.Contains(body, `data-pk-wait="600"`) {
		t.Fatalf("after %d failures: %d %s", loginMaxAttempts, res.StatusCode, body)
	}
}

func TestPagesAndAPI(t *testing.T) {
	u := newUI(t, Config{Password: password})
	anon := newClient(t, u)
	if res := anon.do("GET", "/ui-api/status", ""); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("ui-api without a session: %d", res.StatusCode)
	}

	c := newClient(t, u)
	csrf := c.login("admin", password)

	for _, p := range pageList {
		res := c.do("GET", p.Path, "")
		body := text(t, res)
		if res.StatusCode != 200 || !strings.Contains(body, "<title>PK95 DynDNS - "+p.Label+"</title>") ||
			!strings.Contains(body, `href="`+p.Path+`" aria-current="page"`) || !strings.Contains(body, "data-page") {
			t.Fatalf("%s: %d", p.Path, res.StatusCode)
		}
		if strings.Contains(body, apiToken) {
			t.Fatalf("%s carries the API token", p.Path)
		}
		if res.Header.Get("Content-Security-Policy") == "" || res.Header.Get("X-Frame-Options") != "DENY" {
			t.Fatalf("%s without security headers", p.Path)
		}
	}

	// reads go through the session, without the API token
	if res := c.do("GET", "/ui-api/status", ""); res.StatusCode != 200 || !strings.Contains(text(t, res), `"entries"`) {
		t.Fatalf("status over the session: %d", res.StatusCode)
	}
	// writes need the CSRF token
	acc := `{"name":"Cloudflare","provider":"cloudflare","secrets":{"token":"geheimes-beispiel-token-0123456789"}}`
	for name, tok := range map[string]string{"missing": "", "wrong": csrf + "x"} {
		var hdr []string
		if tok != "" {
			hdr = []string{"X-CSRF-Token", tok}
		}
		if res := c.do("POST", "/ui-api/accounts", acc, hdr...); res.StatusCode != http.StatusForbidden {
			t.Fatalf("%s CSRF token: %d", name, res.StatusCode)
		}
	}
	res := c.do("POST", "/ui-api/accounts", acc, "X-CSRF-Token", csrf)
	body := text(t, res)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create account: %d %s", res.StatusCode, body)
	}
	// the provider's credential never comes back to the browser
	list := text(t, c.do("GET", "/ui-api/accounts", ""))
	if strings.Contains(body, "geheimes-beispiel") || strings.Contains(list, "geheimes-beispiel") || !strings.Contains(list, `"set":true`) {
		t.Fatalf("secret in the answer: %s %s", body, list)
	}
	// a session is no API token: /api/ keeps asking for the bearer token
	if res := c.do("GET", "/api/status", ""); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("/api/ with a session only: %d", res.StatusCode)
	}
	if res := c.do("GET", "/api/status", "", "Authorization", "Bearer "+apiToken); res.StatusCode != 200 {
		t.Fatalf("/api/ with the token: %d", res.StatusCode)
	}
}

func TestLogout(t *testing.T) {
	u := newUI(t, Config{Password: password})
	c := newClient(t, u)
	csrf := c.login("admin", password)
	// a form that has run out: the 419 page of PK95 Design
	if res := c.do("POST", "/logout", form("csrf_token", "falsch")); res.StatusCode != 419 || !strings.Contains(text(t, res), "Formular abgelaufen") {
		t.Fatalf("logout without the token: %d", res.StatusCode)
	}
	if res := c.do("GET", "/", ""); res.StatusCode != 200 {
		t.Fatal("still logged in after a refused logout")
	}
	res := c.do("POST", "/logout", form("csrf_token", csrf))
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login" {
		t.Fatalf("logout: %d", res.StatusCode)
	}
	if res := c.do("GET", "/", ""); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("page after logout: %d", res.StatusCode)
	}
}

func TestStatic(t *testing.T) {
	u := newUI(t, Config{Password: password})
	c := newClient(t, u)
	for _, p := range []string{"/ui/pk95-ui.js", "/ui/components.css", "/ui/tokens.css", "/ui/fonts.css", "/ui/theme.js", "/ui/icons.svg",
		"/static/dyndns.js", "/static/dyndns.css"} {
		res := c.do("GET", p, "")
		if res.StatusCode != 200 || res.Header.Get("ETag") == "" || res.Header.Get("Cache-Control") != "no-cache" {
			t.Errorf("%s: %d %v", p, res.StatusCode, res.Header)
		}
		// with the version of the page: kept a week
		if res := c.do("GET", p+"?v="+u.c.Version, ""); res.Header.Get("Cache-Control") != "public, max-age=604800, immutable" {
			t.Errorf("%s with the version: %v", p, res.Header)
		}
	}
	for _, p := range []string{"/ui/", "/ui/fonts/", "/static/", "/ui/pk95.css", "/static/app.js"} {
		if res := c.do("GET", p, ""); res.StatusCode != http.StatusNotFound {
			t.Errorf("%s lists: %d", p, res.StatusCode)
		}
	}
}

// The login page shows the app's drawing (one per theme, from 1024 px on); both files are served
// without a login, as SVG images and without a wider content security policy. The drawings of the
// other apps are not shipped.
func TestLoginDrawing(t *testing.T) {
	u := newUI(t, Config{Password: password})
	c := newClient(t, u)
	res := c.do("GET", "/login", "")
	page := text(t, res)
	if csp := res.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "img-src 'self' data:;") {
		t.Errorf("CSP %q", csp)
	}
	if !strings.Contains(page, `class="pk-sheetpage pk-sheetpage--plan"`) {
		t.Error("no place for the drawing")
	}
	for path, class := range map[string]string{
		"/ui/plans/dyndns.svg":      `class="pk-sheetpage__plan"`,
		"/ui/plans/dyndns-dark.svg": `class="pk-sheetpage__plan pk-sheetpage__plan--dark"`,
	} {
		img := regexp.MustCompile(`<img[^>]*src="` + regexp.QuoteMeta(path) + `\?v=[^"]*"[^>]*>`).FindString(page)
		if !strings.Contains(img, class) || !strings.Contains(img, `alt=""`) {
			t.Errorf("%s on the login page: %q", path, img)
		}
		res := newClient(t, u).do("GET", path, "") // a fresh browser, no session
		body := text(t, res)
		if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "image/svg+xml" || !strings.HasPrefix(body, "<svg ") {
			t.Errorf("%s: %d %s", path, res.StatusCode, res.Header.Get("Content-Type"))
		}
	}
	files, err := webFS.ReadDir("web/ui/plans")
	if err != nil || len(files) != 2 {
		t.Errorf("drawings shipped: %v %v", files, err)
	}
}

func TestSecureCookieBehindHTTPS(t *testing.T) {
	u := newUI(t, Config{Password: password})
	req := httptest.NewRequest("GET", "/login", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	u.ServeHTTP(w, req)
	for _, ck := range w.Result().Cookies() {
		if !ck.Secure {
			t.Fatalf("%s not Secure behind HTTPS", ck.Name)
		}
	}
}

// Parallel wrong passwords cannot pass the limit: every attempt is counted before the check.
func TestLoginLimitParallel(t *testing.T) {
	hash, _ := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	u := newUI(t, Config{PasswordHash: string(hash), Sleep: func(time.Duration) { time.Sleep(50 * time.Millisecond) }})
	var wg sync.WaitGroup
	var mu sync.Mutex
	got := map[int]int{}
	for range 30 {
		c := newClient(t, u)
		token := find(t, formToken, text(t, c.do("GET", "/login", "")))
		wg.Go(func() {
			s := c.do("POST", "/login", form("csrf_token", token, "username", "admin", "password", "falsch")).StatusCode
			mu.Lock()
			got[s]++
			mu.Unlock()
		})
	}
	wg.Wait()
	if got[http.StatusUnauthorized] != loginMaxAttempts || got[http.StatusTooManyRequests] != 30-loginMaxAttempts {
		t.Fatalf("answers %v, want %d checked", got, loginMaxAttempts)
	}
}

// A right password uses up no attempt: the last one before the limit still signs in, and
// confirmations with the right password never lock anybody out.
func TestRightPasswordUsesNoAttempt(t *testing.T) {
	u := newUI(t, Config{Password: password})
	c := newClient(t, u)
	login := func(pass string) int {
		token := find(t, formToken, text(t, c.do("GET", "/login", "")))
		return c.do("POST", "/login", form("csrf_token", token, "username", "admin", "password", pass)).StatusCode
	}
	for i := 0; i < loginMaxAttempts-1; i++ {
		if s := login("falsch"); s != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i+1, s)
		}
	}
	if s := login(password); s != http.StatusSeeOther {
		t.Fatalf("right password as the last attempt: %d", s)
	}
	csrf := find(t, regexp.MustCompile(`<meta name="csrf-token" content="([^"]+)"`), text(t, c.do("GET", "/", "")))
	confirm := func(pass string) int {
		return c.do("POST", "/account/confirm", `{"password":"`+pass+`"}`, "X-CSRF-Token", csrf).StatusCode
	}
	for i := range 2 * loginMaxAttempts {
		if s := confirm(password); s != http.StatusNoContent {
			t.Fatalf("confirmation %d: %d", i+1, s)
		}
	}
	for i := 0; i < loginMaxAttempts; i++ {
		if s := confirm("falsch"); s != http.StatusUnprocessableEntity {
			t.Fatalf("wrong confirmation %d: %d", i+1, s)
		}
	}
	if s := confirm(password); s != http.StatusTooManyRequests {
		t.Fatalf("after %d wrong confirmations: %d", loginMaxAttempts, s)
	}
}

// TestErrorPages: the web interface answers errors with its own German pages in PK95 Design;
// /api, /core and /ui-api keep answering JSON.
func TestErrorPages(t *testing.T) {
	u := newUI(t, Config{Password: password, Version: "1.8.0-test"})
	c := newClient(t, u)
	check := func(name string, res *http.Response, want int, text string) {
		t.Helper()
		body := readAll(t, res)
		if res.StatusCode != want || !strings.Contains(body, fmt.Sprintf(`data-error-page="%d"`, want)) || !strings.Contains(body, text) ||
			!strings.Contains(body, `class="pk-sheet"`) || res.Header.Get("Content-Type") != "text/html; charset=utf-8" ||
			res.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d, want the page %d with %q: %v\n%.600s", name, res.StatusCode, want, text, res.Header, body)
		}
	}
	html := []string{"Accept", "text/html"}

	// 404: a page that does not exist; the APIs keep JSON
	check("404", c.do("GET", "/gibt-es-nicht", "", html...), http.StatusNotFound, "Diese Seite gibt es nicht")
	check("404 asset", c.do("GET", "/ui/gibt-es-nicht.css", "", html...), http.StatusNotFound, "Diese Seite gibt es nicht")
	for _, p := range []string{"/api/gibt-es-nicht", "/ui-api/gibt-es-nicht"} {
		res := c.do("GET", p, "", html...)
		if res.StatusCode == http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "application/json") {
			t.Errorf("%s: %d %s", p, res.StatusCode, res.Header.Get("Content-Type"))
		}
	}

	// 419: a form that has run out (logout with an old token)
	c.login("admin", password)
	check("419", c.do("POST", "/logout", form("csrf_token", "alt")), 419, "Formular abgelaufen")

	// 429: too many failed logins, the button counts down
	other := newClient(t, u)
	var res *http.Response
	for range loginMaxAttempts + 1 {
		token := find(t, formToken, text(t, other.do("GET", "/login", "")))
		res = other.do("POST", "/login", form("csrf_token", token, "username", "admin", "password", "falsch"))
	}
	body := readAll(t, res)
	if res.StatusCode != http.StatusTooManyRequests || !strings.Contains(body, `data-error-page="429"`) || !strings.Contains(body, "data-pk-wait=") {
		t.Errorf("429: %d %.400s", res.StatusCode, body)
	}

	// 403 and 500: rendered the same way
	for want, text := range map[int]string{http.StatusForbidden: "Kein Zugriff", http.StatusInternalServerError: "Da ist etwas schiefgelaufen"} {
		rec := httptest.NewRecorder()
		u.errorPage(rec, httptest.NewRequest("GET", "/", nil), want)
		check(strconv.Itoa(want), rec.Result(), want, text)
	}
}

func readAll(t *testing.T, res *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
