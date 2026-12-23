// Package ui is the standalone web interface of PK95 DynDNS in PK95 Design (the package of
// ~/code/pk95design, copied unchanged to web/ui; DynDNS's own behaviour is web/static/dyndns.js).
// The pages follow PK95 Core's DynDNS module: same titles, texts, columns and order.
//
// It is on only when a password is set (PK95_UI_PASSWORD or PK95_UI_PASSWORD_HASH); without
// one the app answers exactly as before. The pages render on the server from the app's own API,
// called in-process with the session; their actions call the API under /ui-api/… (= /api/…)
// with the session cookie and a CSRF token. The API token never goes to the browser, and the
// API keeps accepting it as before.
package ui

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/bcrypt"

	"pk95dyndns/internal/api"
	"pk95dyndns/internal/routes"
)

//go:embed web
var webFS embed.FS

// Config of the web interface.
type Config struct {
	User         string // PK95_UI_USER, default "admin"
	Password     string // PK95_UI_PASSWORD (plain)
	PasswordHash string // PK95_UI_PASSWORD_HASH (bcrypt); wins over Password
	URL          string // PK95_UI_URL, the HTTPS address of the interface: passkeys only with it
	Store        Store  // passkeys (the app's database); nil: no passkeys
	SessionFile  string // remembered sessions across restarts (in the data volume); "": memory only
	Demo         bool   // demo mode (PK95_DEMO): login hint, banner, passkeys locked; main adds demo.ReadOnly
	Version      string

	// TrustedProxies (PK95_TRUSTED_PROXIES): peers whose X-Forwarded-For names the visitor, for
	// the login limit; empty: the header is ignored
	TrustedProxies []netip.Prefix

	Now   func() time.Time
	Sleep func(time.Duration) // the pause after a failed login; tests pass a no-op
}

// Enabled reports whether the interface runs: only with a password.
func (c Config) Enabled() bool { return c.Password != "" || c.PasswordHash != "" }

// UI serves the interface and hands everything else to the API.
type UI struct {
	c      Config
	next   http.Handler
	mux    *routes.Mux
	pages  map[string]*template.Template
	login  *template.Template // the login and the error pages
	assets http.Handler
	etags  map[string]string // ETag of each file under /ui/ and /static/

	sessions *sessions
	limiter  *limiter
	pk       *passkeys
}

// page is one entry of the sidebar; the order is Core's menu (api.ManifestFor).
type page struct {
	Key, Path, Label, Icon string
}

// accountPage: /account with the passkeys, in the user menu (not in the sidebar).
var accountPage = page{Key: "account", Path: "/account", Label: "Passkeys", Icon: "key"}

var pageList = []page{
	{Key: "overview", Path: "/", Label: "Übersicht", Icon: "home"},
	{Key: "entries", Path: "/eintraege", Label: "Einträge", Icon: "list"},
	{Key: "accounts", Path: "/konten", Label: "Konten", Icon: "key"},
	{Key: "history", Path: "/verlauf", Label: "Verlauf", Icon: "clock"},
	{Key: "settings", Path: "/einstellungen", Label: "Einstellungen", Icon: "cog"},
}

// New builds the interface in front of next (the API handler).
func New(c Config, next http.Handler) (*UI, error) {
	if !c.Enabled() {
		return nil, errors.New("ui: no password set")
	}
	if c.PasswordHash != "" {
		if _, err := bcrypt.Cost([]byte(c.PasswordHash)); err != nil {
			return nil, fmt.Errorf("PK95_UI_PASSWORD_HASH is not a bcrypt hash: %w", err)
		}
	}
	if strings.TrimSpace(c.User) == "" {
		c.User = "admin"
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Sleep == nil {
		c.Sleep = time.Sleep
	}
	u := &UI{c: c, next: next, mux: &routes.Mux{}, pages: map[string]*template.Template{},
		sessions: newSessions(c.Now), limiter: newLimiter(c.Now), pk: newPasskeys(c)}
	if c.SessionFile != "" {
		u.sessions.persist(c.SessionFile, loginCheck(c))
	}
	if err := u.parseTemplates(); err != nil {
		return nil, err
	}
	var err error
	if u.etags, err = assetTags(); err != nil {
		return nil, err
	}
	web, _ := fs.Sub(webFS, "web")
	u.assets = http.FileServerFS(web)
	u.routes()
	return u, nil
}

func (u *UI) parseTemplates() error {
	icons, err := spriteIcons()
	if err != nil {
		return err
	}
	funcs := u.funcs(icons)
	base, err := template.New("").Funcs(funcs).ParseFS(webFS, "web/templates/layout.html", "web/templates/partials.html")
	if err != nil {
		return err
	}
	for _, p := range append(pageList, accountPage) {
		t, err := template.Must(base.Clone()).ParseFS(webFS, "web/templates/"+p.Key+".html")
		if err != nil {
			return err
		}
		u.pages[p.Key] = t
	}
	// login and error pages: the sheet of PK95 Design, with the head of layout.html
	u.login, err = template.New("").Funcs(funcs).ParseFS(webFS, "web/templates/layout.html", "web/templates/login.html")
	return err
}

// Routes lists the patterns of all routes of the interface, without the ones of the API.
func (u *UI) Routes() []string { return u.mux.Patterns() }

func (u *UI) routes() {
	m := u.mux
	m.HandleFunc("GET /login", u.handleLoginPage)
	m.HandleFunc("POST /login", u.handleLogin)
	m.HandleFunc("POST /logout", u.handleLogout)
	m.HandleFunc("GET /login/passkey/options", u.handlePasskeyLoginOptions)
	m.HandleFunc("POST /login/passkey", u.handlePasskeyLogin)
	m.HandleFunc("GET /account", u.handlePage(accountPage, func(*http.Request) any { return nil }))
	m.HandleFunc("GET /account/passkeys", u.handlePasskeyList)
	m.HandleFunc("GET /account/passkeys/options", u.handlePasskeyRegisterOptions)
	m.HandleFunc("POST /account/passkeys", u.handlePasskeyRegister)
	m.HandleFunc("DELETE /account/passkeys/{id}", u.handlePasskeyDelete)
	m.HandleFunc("POST /account/confirm", u.handleConfirm)

	m.HandleFunc("GET /ui/", u.serveAsset)
	m.HandleFunc("GET /static/", u.serveAsset)

	m.HandleFunc("/ui-api/", u.handleAPI)
	views := map[string]func(*http.Request) any{
		"overview": u.overview, "entries": u.entries, "accounts": u.accounts, "history": u.history, "settings": u.settings,
	}
	for _, p := range pageList {
		pattern := "GET " + p.Path
		if p.Path == "/" {
			pattern = "GET /{$}"
		}
		m.HandleFunc(pattern, u.handlePage(p, views[p.Key]))
	}
	// everything else: a browser gets the 404 page, the rest the API (and its JSON 404) as without the interface
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if wantsPage(r) {
			u.errorPage(w, r, http.StatusNotFound)
			return
		}
		u.next.ServeHTTP(w, r)
	})
}

// wantsPage: a browser opening a page that does not exist; /api, /core and /ui-api keep JSON.
func wantsPage(r *http.Request) bool {
	p := r.URL.Path
	for _, prefix := range []string{"/api/", "/core/", "/ui-api/"} {
		if strings.HasPrefix(p, prefix) || p == strings.TrimSuffix(prefix, "/") {
			return false
		}
	}
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) && strings.Contains(r.Header.Get("Accept"), "text/html")
}

// ServeHTTP adds the security headers to the interface's own answers.
func (u *UI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/api/") && !strings.HasPrefix(r.URL.Path, "/core/") {
		h := w.Header()
		// no inline scripts; the blocks set custom properties inline (style="--pk-min: …")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; "+
			"style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; "+
			"frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
	}
	u.mux.ServeHTTP(w, r)
}

// serveAsset serves PK95 Design (/ui/) and DynDNS's own script and style (/static/) without
// directory listings. The pages link them with ?v=<version>: kept a week; anything else (the
// fonts of fonts.css, a stale tab) revalidates by its ETag, so an update never shows an old file.
func (u *UI) serveAsset(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if u.etags[p] == "" {
		if wantsPage(r) {
			u.errorPage(w, r, http.StatusNotFound)
		} else {
			http.NotFound(w, r)
		}
		return
	}
	if r.URL.Query().Get("v") == u.c.Version {
		w.Header().Set("Cache-Control", "public, max-age=604800, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	w.Header().Set("ETag", u.etags[p])
	u.assets.ServeHTTP(w, r)
}

// spriteIcons: the symbols of ui/icons.svg; {{icon}} refuses others, so a typo fails the page test.
func spriteIcons() (map[string]bool, error) {
	b, err := webFS.ReadFile("web/ui/icons.svg")
	if err != nil {
		return nil, err
	}
	icons := map[string]bool{}
	for _, m := range regexp.MustCompile(`<symbol[^>]* id="([a-z0-9-]+)"`).FindAllSubmatch(b, -1) {
		icons[string(m[1])] = true
	}
	if len(icons) == 0 {
		return nil, errors.New("ui: no symbols in ui/icons.svg")
	}
	return icons, nil
}

// assetTags: an ETag per embedded file of ui/ and static/, keyed by its path ("/ui/…").
func assetTags() (map[string]string, error) {
	tags := map[string]string{}
	err := fs.WalkDir(webFS, "web", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !(strings.HasPrefix(p, "web/ui/") || strings.HasPrefix(p, "web/static/")) {
			return err
		}
		b, err := webFS.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		tags[strings.TrimPrefix(p, "web")] = `"` + hex.EncodeToString(sum[:8]) + `"`
		return nil
	})
	return tags, err
}

// ---------------------------------------------------------------- pages

type pageData struct {
	Page     page
	Pages    []page
	User     string
	Initials string
	CSRF     string
	Version  string
	Demo     bool
	Data     any
}

func (u *UI) handlePage(p page, view func(*http.Request) any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s := u.sessions.get(r)
		if s == nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		var buf bytes.Buffer
		err := u.pages[p.Key].ExecuteTemplate(&buf, "layout", pageData{
			Page: p, Pages: pageList, User: s.user, Initials: initials(s.user), CSRF: s.csrf, Version: u.c.Version,
			Demo: u.c.Demo, Data: view(r),
		})
		if err != nil {
			slog.Error("ui: page", "page", p.Key, "error", err)
			u.errorPage(w, r, http.StatusInternalServerError)
			return
		}
		pageHeaders(w)
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(buf.Bytes())
		}
	}
}

func pageHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
}

// render writes a template of the login set (the login page).
func (u *UI) render(w http.ResponseWriter, name string, status int, data any) {
	var buf bytes.Buffer
	if err := u.login.ExecuteTemplate(&buf, name, data); err != nil {
		slog.Error("ui: template", "name", name, "error", err)
		http.Error(w, "Interner Fehler.", http.StatusInternalServerError)
		return
	}
	pageHeaders(w)
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// get calls the API in-process, authenticated by the session (api.Trusted); the answer lands in
// v. It returns the API's error message ("" on success).
func (u *UI) get(r *http.Request, path string, q url.Values, v any) string {
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, path, nil)
	if err != nil {
		return "Interner Fehler."
	}
	req.Header.Set("Accept", "application/json")
	req.RemoteAddr = r.RemoteAddr
	rec := httptest.NewRecorder()
	u.next.ServeHTTP(rec, api.Trusted(req))
	if rec.Code != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(rec.Body.Bytes(), &e) != nil || e.Error == "" {
			e.Error = fmt.Sprintf("Fehler %d.", rec.Code)
		}
		return e.Error
	}
	if err := json.Unmarshal(rec.Body.Bytes(), v); err != nil {
		slog.Error("ui: api answer", "path", path, "error", err)
		return "Die Antwort von PK95 DynDNS ist nicht lesbar."
	}
	return ""
}

// ---------------------------------------------------------------- error pages

// errorView: an error page of PK95 Design (site/seiten/fehler*.html).
type errorView struct {
	Version, Title, Text, Href, Button string
	Code, Wait                         int
}

// errorPages: what each error says and the one way on.
var errorPages = map[int]errorView{
	http.StatusForbidden: {Title: "Kein Zugriff", Text: "Diese Seite ist für dein Konto gesperrt.", Href: "/", Button: "Zur Übersicht"},
	http.StatusNotFound: {Title: "Diese Seite gibt es nicht", Text: "Vielleicht ist die Adresse falsch geschrieben. Alle Seiten von PK95 DynDNS erreichst du über die Übersicht.",
		Href: "/", Button: "Zur Übersicht"},
	419: {Title: "Formular abgelaufen", Text: "Das Formular war zu lange offen oder du bist inzwischen abgemeldet. Lade die Seite neu und versuche es noch einmal.",
		Href: "/", Button: "Neu laden"},
	http.StatusTooManyRequests: {Title: "Zu viele Versuche", Text: "Zum Schutz vor fremden Zugriffen ist die Anmeldung kurz gesperrt.", Href: "/login", Button: "Zur Anmeldung"},
	http.StatusInternalServerError: {Title: "Da ist etwas schiefgelaufen", Text: "Der Fehler liegt an PK95 DynDNS, nicht an dir. Kommt er wieder, steht der Grund im Protokoll.",
		Href: "", Button: "Neu laden"},
}

// errorPage writes the error page of code.
func (u *UI) errorPage(w http.ResponseWriter, r *http.Request, code int) {
	v, ok := errorPages[code]
	if !ok {
		v = errorPages[http.StatusInternalServerError]
	}
	v.Version, v.Code = u.c.Version, code
	u.writeError(w, r, v)
}

// lockedPage: the 429 page after too many failed logins; its button counts down the wait.
func (u *UI) lockedPage(w http.ResponseWriter, r *http.Request, wait time.Duration) {
	v := errorPages[http.StatusTooManyRequests]
	v.Version, v.Code = u.c.Version, http.StatusTooManyRequests
	v.Wait = max(1, int(math.Ceil(wait.Seconds())))
	minutes := max(1, int(math.Ceil(wait.Minutes())))
	if minutes == 1 {
		v.Text += " Versuche es in einer Minute noch einmal."
	} else {
		v.Text += fmt.Sprintf(" Versuche es in %d Minuten noch einmal.", minutes)
	}
	u.writeError(w, r, v)
}

func (u *UI) writeError(w http.ResponseWriter, r *http.Request, v errorView) {
	var buf bytes.Buffer
	if err := u.login.ExecuteTemplate(&buf, "error", v); err != nil {
		slog.Error("ui: error page", "code", v.Code, "error", err)
		http.Error(w, v.Title, v.Code)
		return
	}
	pageHeaders(w)
	w.WriteHeader(v.Code)
	if r.Method != http.MethodHead {
		_, _ = w.Write(buf.Bytes())
	}
}

// ---------------------------------------------------------------- the browser's API

// handleAPI passes /ui-api/<route> to the API as /api/<route>, authenticated by the session.
// Every request other than GET needs the session's CSRF token (X-CSRF-Token).
func (u *UI) handleAPI(w http.ResponseWriter, r *http.Request) {
	s := u.sessions.get(r)
	if s == nil {
		writeJSON(w, http.StatusUnauthorized, "Nicht angemeldet.")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && !equal(r.Header.Get("X-CSRF-Token"), s.csrf) {
		writeJSON(w, http.StatusForbidden, "Die Sitzung ist abgelaufen. Bitte die Seite neu laden.")
		return
	}
	r2 := r.Clone(r.Context())
	r2.URL.Path = "/api/" + strings.TrimPrefix(r.URL.Path, "/ui-api/")
	r2.URL.RawPath = ""
	r2.Header.Del("Authorization")
	u.next.ServeHTTP(w, api.Trusted(r2))
}

func writeJSON(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// initials: the first two letters of the user name, for the round badge in the top bar.
func initials(user string) string {
	var out []rune
	for _, r := range user {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			out = append(out, unicode.ToUpper(r))
			if len(out) == 2 {
				break
			}
		}
	}
	return string(out)
}

// ---------------------------------------------------------------- template functions

func (u *UI) funcs(icons map[string]bool) template.FuncMap {
	return template.FuncMap{
		// icon: a symbol of ui/icons.svg (site/bausteine/symbole.html)
		"icon": func(name string) (template.HTML, error) {
			if !icons[name] {
				return "", fmt.Errorf("icon %q is not in ui/icons.svg", name)
			}
			return template.HTML(`<svg class="pk-icon" aria-hidden="true"><use href="/ui/icons.svg?v=` +
				template.HTMLEscapeString(u.c.Version) + `#` + name + `"/></svg>`), nil
		},
		"when": when,
		"ago":  func(ms int64) string { return ago(ms, u.c.Now()) },
		// addr: an address that may break only after a colon (IPv6 groups), never inside a number
		"addr": func(s string) template.HTML {
			return template.HTML(strings.ReplaceAll(template.HTMLEscapeString(s), ":", ":<wbr>"))
		},
		"json": func(v any) (string, error) {
			b, err := json.Marshal(v)
			return string(b), err
		},
		"dict": func(kv ...any) (map[string]any, error) {
			if len(kv)%2 != 0 {
				return nil, errors.New("ui: dict needs pairs")
			}
			m := map[string]any{}
			for i := 0; i+1 < len(kv); i += 2 {
				k, ok := kv[i].(string)
				if !ok {
					return nil, errors.New("ui: dict keys are strings")
				}
				m[k] = kv[i+1]
			}
			return m, nil
		},
	}
}
