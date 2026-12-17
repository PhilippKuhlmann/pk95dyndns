// Package ui is the standalone web interface of PK95 DynDNS: the pages of PK95 Core's DynDNS
// module, built from the PK95 UI kit (web/ui, a copy of ui-kit/dist of PK95 Core v1.42.1).
//
// It is on only when a password is set (PK95_UI_PASSWORD or PK95_UI_PASSWORD_HASH); without
// one the app answers exactly as before. The pages talk to the app's own API under /ui-api/…
// (= /api/…) with the session cookie and a CSRF token; the API token never goes to the browser,
// and the API keeps accepting it as before.
package ui

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"net/netip"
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
	c     Config
	next  http.Handler
	mux   *routes.Mux
	pages map[string]*template.Template
	login *template.Template

	sessions *sessions
	limiter  *limiter
	pk       *passkeys
}

// accountPage: /account with the passkeys, in the user menu (not in the sidebar).
var accountPage = page{Key: "account", Path: "/account", Label: "Passkeys", Icon: "key"}

// page is one entry of the sidebar; the order is Core's menu (api.ManifestFor).
type page struct {
	Key, Path, Label, Icon string
}

var pageList = []page{
	{Key: "overview", Path: "/", Label: "Übersicht", Icon: "globe"},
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
	u.routes()
	return u, nil
}

func (u *UI) parseTemplates() error {
	funcs := template.FuncMap{"icon": icon, "cls": cls, "dict": dict}
	base, err := template.New("layout.html").Funcs(funcs).ParseFS(webFS, "web/templates/layout.html", "web/templates/partials.html")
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
	u.login, err = template.New("login.html").Funcs(funcs).ParseFS(webFS, "web/templates/login.html")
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
	m.HandleFunc("GET /account", u.handlePage(accountPage))
	m.HandleFunc("GET /account/passkeys", u.handlePasskeyList)
	m.HandleFunc("GET /account/passkeys/options", u.handlePasskeyRegisterOptions)
	m.HandleFunc("POST /account/passkeys", u.handlePasskeyRegister)
	m.HandleFunc("DELETE /account/passkeys/{id}", u.handlePasskeyDelete)
	m.HandleFunc("POST /account/confirm", u.handleConfirm)

	assets, _ := fs.Sub(webFS, "web/ui")
	m.Handle("GET /ui/", http.StripPrefix("/ui/", staticFiles(assets)))
	m.HandleFunc("GET /static/app.js", func(w http.ResponseWriter, _ *http.Request) {
		b, _ := webFS.ReadFile("web/app.js")
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(b)
	})

	m.HandleFunc("/ui-api/", u.handleAPI)
	for _, p := range pageList {
		pattern := "GET " + p.Path
		if p.Path == "/" {
			pattern = "GET /{$}"
		}
		m.HandleFunc(pattern, u.handlePage(p))
	}
	// everything else: the API (and its 404) as without the interface
	m.Handle("/", u.next)
}

// ServeHTTP adds the security headers to the interface's own answers.
func (u *UI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/api/") && !strings.HasPrefix(r.URL.Path, "/core/") {
		h := w.Header()
		// Alpine evaluates its expressions with Function(): 'unsafe-eval'; no inline scripts.
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-eval'; "+
			"style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; "+
			"frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
	}
	u.mux.ServeHTTP(w, r)
}

// staticFiles serves the UI kit without directory listings.
func staticFiles(fsys fs.FS) http.Handler {
	files := http.FileServerFS(fsys)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "" || strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r)
			return
		}
		// the pages load them with ?v=<version>
		w.Header().Set("Cache-Control", "public, max-age=86400")
		files.ServeHTTP(w, r)
	})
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
}

func (u *UI) handlePage(p page) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s := u.sessions.get(r)
		if s == nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		u.render(w, u.pages[p.Key], http.StatusOK, pageData{
			Page: p, Pages: pageList, User: s.user, Initials: initials(s.user), CSRF: s.csrf, Version: u.c.Version,
			Demo: u.c.Demo,
		})
	}
}

func (u *UI) render(w http.ResponseWriter, t *template.Template, status int, data any) {
	var b strings.Builder
	if err := t.Execute(&b, data); err != nil {
		http.Error(w, "Interner Fehler.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(b.String()))
}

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

// icon is an icon of the UI kit's sprite (Heroicons outline).
func icon(name, class string) template.HTML {
	return template.HTML(`<svg class="` + template.HTMLEscapeString(class) +
		`" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><use href="/ui/icons.svg#` +
		template.HTMLEscapeString(name) + `"></use></svg>`)
}

const btnBase = "items-center justify-center gap-1.5 rounded-lg font-DINPro-bold shadow-xs transition-colors focus:outline-hidden " +
	"focus:ring-2 focus:ring-offset-2 disabled:opacity-50 dark:focus:ring-offset-gray-800"

const symBase = "inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-gray-200 bg-white shadow-xs " +
	"transition-colors focus:outline-hidden focus:ring-2 focus:ring-offset-2 disabled:opacity-50 dark:border-gray-600 " +
	"dark:bg-gray-800 dark:hover:bg-gray-700 dark:focus:ring-offset-gray-800"

const panelBase = "rounded-xl border border-gray-200 bg-white shadow-xs dark:border-gray-700 dark:bg-gray-800"

// classes are the class lists of Core's Blade components (x-input.button, x-panel, …) the
// templates use by name: {{cls "btn-gray"}}.
var classes = map[string]string{
	"btn":               btnBase + " inline-flex px-4 py-2 text-sm bg-cerulean-600 text-white hover:bg-cerulean-700 focus:ring-cerulean-500",
	"btn-gray":          btnBase + " inline-flex px-4 py-2 text-sm bg-white text-gray-700 border border-gray-300 hover:bg-gray-50 focus:ring-cerulean-500 dark:bg-gray-700 dark:text-gray-200 dark:border-gray-600 dark:hover:bg-gray-600",
	"btn-sm":            btnBase + " inline-flex px-3 py-1.5 text-xs bg-cerulean-600 text-white hover:bg-cerulean-700 focus:ring-cerulean-500",
	"btn-sm-gray":       btnBase + " inline-flex px-3 py-1.5 text-xs bg-white text-gray-700 border border-gray-300 hover:bg-gray-50 focus:ring-cerulean-500 dark:bg-gray-700 dark:text-gray-200 dark:border-gray-600 dark:hover:bg-gray-600",
	"sym":               symBase + " text-cerulean-600 hover:border-cerulean-300 hover:bg-cerulean-50 focus:ring-cerulean-500 dark:text-cerulean-400",
	"sym-rot":           symBase + " text-red-600 hover:border-red-300 hover:bg-red-50 focus:ring-red-500 dark:text-red-400",
	"sym-grau":          symBase + " text-gray-600 hover:border-gray-300 hover:bg-gray-50 focus:ring-cerulean-500 dark:text-gray-300",
	"panel":             panelBase + " p-5",
	"panel-eng":         panelBase + " p-4",
	"panel-keins":       panelBase,
	"callout":           "flex flex-wrap items-center justify-between gap-3 p-4 shadow-xs transition rounded-xl border border-cerulean-200 bg-cerulean-50 hover:border-cerulean-400 dark:bg-cerulean-900/10 dark:border-cerulean-800 dark:hover:border-cerulean-600",
	"callout-gelb":      "flex flex-wrap items-center justify-between gap-3 p-4 shadow-xs transition rounded-xl border border-amber-300 bg-amber-50 dark:border-amber-700/60 dark:bg-amber-900/20",
	"callout-head":      "font-DINPro-bold text-cerulean-900 dark:text-cerulean-200",
	"callout-text":      "text-sm text-cerulean-700 dark:text-cerulean-400",
	"callout-gelb-head": "font-DINPro-bold text-amber-900 dark:text-amber-200",
	"callout-gelb-text": "text-sm text-amber-800 dark:text-amber-300",
	"label":             "block font-medium text-sm text-gray-900 dark:text-gray-100",
	"hilfe":             "mt-1 block text-xs text-gray-500 dark:text-gray-400",
	"input":             "rounded-lg shadow-xs dark:bg-gray-700 dark:text-gray-100 disabled:opacity-60",
	"select":            "w-full rounded-lg border bg-white px-3 py-2 text-base shadow-xs dark:bg-gray-700 text-gray-900 dark:text-gray-100 disabled:opacity-60",
	"textarea":          "w-full min-w-0 resize-y font-mono text-xs leading-relaxed rounded-lg shadow-xs dark:bg-gray-700 dark:text-gray-100",
	"checkbox":          "mt-0.5 rounded border-gray-300 text-cerulean-600 focus:ring-cerulean-500 dark:border-gray-600 dark:bg-gray-700",
	"field-ok":          "border-gray-300 dark:border-gray-700 focus:border-cerulean-500 focus:ring-cerulean-500",
	"link":              "text-sm font-medium text-cerulean-700 hover:underline dark:text-cerulean-300",
	"thead":             "border-b border-gray-200 text-xs uppercase tracking-wide text-gray-500 dark:border-gray-700 dark:text-gray-400",
	"tbody":             "divide-y divide-gray-100 dark:divide-gray-700",
	"chips":             "flex flex-wrap gap-1",
	"chip-on":           "rounded-lg border transition-colors px-3 py-1.5 text-sm border-cerulean-600 bg-cerulean-600 text-white",
	"chip-off":          "rounded-lg border transition-colors px-3 py-1.5 text-sm border-gray-200 bg-white text-gray-700 hover:bg-gray-100 dark:border-gray-700 dark:bg-gray-800 dark:text-gray-300 dark:hover:bg-gray-700",
	"filter-select":     "w-full rounded-lg border bg-white px-3 py-2 text-base shadow-xs dark:bg-gray-700 text-gray-900 dark:text-gray-100 border-gray-300 dark:border-gray-700 focus:border-cerulean-500 dark:focus:border-cerulean-500 focus:ring-cerulean-500",
}

// cls returns the class list of a component; an unknown name is a template error.
func cls(name string) (string, error) {
	c, ok := classes[name]
	if !ok {
		return "", fmt.Errorf("ui: unknown class set %q", name)
	}
	return c, nil
}

// dict builds the argument of a template call: dict "key" value "key" value.
func dict(kv ...string) (map[string]string, error) {
	if len(kv)%2 != 0 {
		return nil, fmt.Errorf("ui: dict needs pairs")
	}
	m := map[string]string{}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m, nil
}
