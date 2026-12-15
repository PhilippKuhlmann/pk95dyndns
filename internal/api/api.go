// Package api is the HTTP API of PK95 DynDNS (docs/api.md).
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"pk95dyndns/internal/engine"
	"pk95dyndns/internal/events"
	"pk95dyndns/internal/ipdetect"
	"pk95dyndns/internal/routes"
	"pk95dyndns/internal/store"
)

const (
	minTokenLen = 32
	maxBody     = 1 << 20
)

// Deps are the API's collaborators.
type Deps struct {
	Version  string
	CoreMode bool
	Token    string // PK95_CORE_TOKEN in Core mode, PK95DYNDNS_TOKEN standalone
	Store    *store.Store
	Engine   *engine.Engine
	Detector *ipdetect.Detector
	Now      func() time.Time
}

// API serves the routes.
type API struct {
	d         Deps
	tokenHash [32]byte
	tokenOK   bool
	mux       *routes.Mux

	rlMu      sync.Mutex
	rateLimit map[string]time.Time
}

// New builds the handler.
func New(d Deps) *API {
	if d.Now == nil {
		d.Now = time.Now
	}
	a := &API{d: d, mux: &routes.Mux{}, rateLimit: map[string]time.Time{}}
	if len(d.Token) >= minTokenLen {
		a.tokenHash = sha256.Sum256([]byte(d.Token))
		a.tokenOK = true
	}
	a.routes()
	return a
}

// Routes lists the patterns of all routes.
func (a *API) Routes() []string { return a.mux.Patterns() }

func (a *API) routes() {
	m := a.mux
	m.HandleFunc("GET /core/health", a.handleHealth)
	m.HandleFunc("GET /core/manifest", a.auth(a.handleManifest))
	m.HandleFunc("POST /core/backup/prepare", a.auth(a.noBody(a.handleBackupPrepare)))

	m.HandleFunc("GET /api/status", a.auth(a.handleStatus))
	m.HandleFunc("GET /api/dashboard", a.auth(a.handleDashboard))
	m.HandleFunc("GET /api/providers", a.auth(a.handleProviders))

	m.HandleFunc("GET /api/accounts", a.auth(a.handleAccounts))
	m.HandleFunc("POST /api/accounts", a.auth(a.handleAccountCreate))
	m.HandleFunc("GET /api/accounts/{id}", a.auth(a.handleAccount))
	m.HandleFunc("PUT /api/accounts/{id}", a.auth(a.handleAccountUpdate))
	m.HandleFunc("DELETE /api/accounts/{id}", a.auth(a.noBody(a.handleAccountDelete)))
	m.HandleFunc("POST /api/accounts/{id}/test", a.auth(a.noBody(a.handleAccountTest)))

	m.HandleFunc("GET /api/entries", a.auth(a.handleEntries))
	m.HandleFunc("POST /api/entries", a.auth(a.handleEntryCreate))
	m.HandleFunc("GET /api/entries/{id}", a.auth(a.handleEntry))
	m.HandleFunc("PUT /api/entries/{id}", a.auth(a.handleEntryUpdate))
	m.HandleFunc("DELETE /api/entries/{id}", a.auth(a.noBody(a.handleEntryDelete)))
	m.HandleFunc("POST /api/entries/{id}/update", a.auth(a.noBody(a.handleEntryForce)))
	m.HandleFunc("POST /api/entries/{id}/reset", a.auth(a.noBody(a.handleEntryReset)))

	m.HandleFunc("GET /api/ip", a.auth(a.handleIP))
	m.HandleFunc("POST /api/ip/detect", a.auth(a.noBody(a.handleIPDetect)))
	m.HandleFunc("GET /api/interfaces", a.auth(a.handleInterfaces))

	m.HandleFunc("GET /api/history", a.auth(a.handleHistory))
	m.HandleFunc("DELETE /api/history", a.auth(a.noBody(a.handleHistoryClear)))

	m.HandleFunc("GET /api/settings", a.auth(a.handleSettings))
	m.HandleFunc("PUT /api/settings", a.auth(a.handleSettingsUpdate))
	m.HandleFunc("POST /api/settings/fritzbox/test", a.auth(a.noBody(a.handleFritzTest)))

	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "Nicht gefunden.")
	})
}

// ServeHTTP adds the body limit and an access log without query strings.
func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	start := time.Now()
	a.mux.ServeHTTP(rec, r)
	if r.URL.Path != "/core/health" {
		slog.Debug("http", "method", r.Method, "path", r.URL.Path, "status", rec.status, "ms", time.Since(start).Milliseconds())
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

// validBearer compares in constant time (over SHA-256, so the length does not leak).
func (a *API) validBearer(r *http.Request) bool {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	token = strings.TrimSpace(token)
	got := sha256.Sum256([]byte(token))
	match := subtle.ConstantTimeCompare(got[:], a.tokenHash[:]) == 1
	return match && a.tokenOK && len(token) >= minTokenLen
}

// trustedKey marks a request that the standalone web interface (internal/ui) has already
// authenticated with its session. Only code in this process can set it.
type trustedKey struct{}

// Trusted returns r marked as authenticated by the web interface's session: the API token is
// not needed and never goes to the browser.
func Trusted(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), trustedKey{}, true))
}

func isTrusted(r *http.Request) bool {
	v, _ := r.Context().Value(trustedKey{}).(bool)
	return v
}

func (a *API) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !isTrusted(r) && !a.validBearer(r) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="pk95dyndns"`)
			writeError(w, http.StatusUnauthorized, "Nicht angemeldet.")
			return
		}
		h(w, r)
	}
}

// noBody accepts routes without payload: no body, {} or [].
func (a *API) noBody(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			tooLarge(w, err)
			return
		}
		switch strings.TrimSpace(string(b)) {
		case "", "{}", "[]":
		default:
			writeError(w, http.StatusBadRequest, "Diese Anfrage erwartet keinen Inhalt.")
			return
		}
		h(w, r)
	}
}

func tooLarge(w http.ResponseWriter, err error) bool {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		writeError(w, http.StatusRequestEntityTooLarge, "Die Anfrage ist zu groß (höchstens 1 MiB).")
		return true
	}
	writeError(w, http.StatusBadRequest, "Die Anfrage kann nicht gelesen werden.")
	return true
}

// decode reads a JSON body into v. false: an error answer was written.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		tooLarge(w, err)
		return false
	}
	if len(bytes.TrimSpace(b)) == 0 {
		writeError(w, http.StatusBadRequest, "Inhalt fehlt.")
		return false
	}
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "Bitte Content-Type: application/json senden.")
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(v); err != nil {
		var te *json.UnmarshalTypeError
		if errors.As(err, &te) && te.Field != "" {
			writeFields(w, map[string]string{te.Field: "Falscher Typ."})
			return false
		}
		writeError(w, http.StatusBadRequest, "Ungültiges JSON.")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeFields(w http.ResponseWriter, fields map[string]string) {
	writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "Bitte Eingaben prüfen.", "fields": fields})
}

func pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusNotFound, "Nicht gefunden.")
		return 0, false
	}
	return id, true
}

func internalError(w http.ResponseWriter, err error) {
	slog.Error("api", "error", err)
	writeError(w, http.StatusInternalServerError, "Interner Fehler.")
}

// limited enforces one call per key and interval; false: 429 written.
func (a *API) limited(w http.ResponseWriter, key string, every time.Duration) bool {
	a.rlMu.Lock()
	defer a.rlMu.Unlock()
	now := a.d.Now()
	if last, ok := a.rateLimit[key]; ok && now.Sub(last) < every {
		writeError(w, http.StatusTooManyRequests, "Bitte kurz warten und erneut versuchen.")
		return false
	}
	a.rateLimit[key] = now
	return true
}

func (a *API) nowMS() int64 { return a.d.Now().UnixMilli() }

// bump returns a new updated_at that differs from the old one (the engine's optimistic check).
func bump(old, now int64) int64 {
	if now <= old {
		return old + 1
	}
	return now
}

// ---------------------------------------------------------------- Core routes

// Manifest is the answer of GET /core/manifest.
type Manifest struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	Version      string     `json:"version"`
	Protocol     int        `json:"protocol"`
	Icon         string     `json:"icon"`
	Menu         []MenuItem `json:"menu"`
	Capabilities []string   `json:"capabilities"`
	Events       []string   `json:"events"`
}

// MenuItem is one page in Core's sidebar.
type MenuItem struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Icon  string `json:"icon"`
}

// ManifestFor returns the manifest of a version.
func ManifestFor(version string) Manifest {
	return Manifest{
		ID: "dyndns", Name: "PK95 DynDNS", Version: version, Protocol: 1, Icon: "globe",
		Menu: []MenuItem{
			{Key: "overview", Label: "Übersicht", Icon: "globe"},
			{Key: "entries", Label: "Einträge", Icon: "list"},
			{Key: "accounts", Label: "Konten", Icon: "key"},
			{Key: "history", Label: "Verlauf", Icon: "clock"},
			{Key: "settings", Label: "Einstellungen", Icon: "cog"},
		},
		Capabilities: []string{"events", "backup"},
		Events:       events.All,
	}
}

func (a *API) handleHealth(w http.ResponseWriter, _ *http.Request) {
	if err := a.d.Store.Ping(); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "version": a.d.Version,
			"error": "Datenbank antwortet nicht."})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": a.d.Version})
}

func (a *API) handleManifest(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, ManifestFor(a.d.Version))
}

func (a *API) handleBackupPrepare(w http.ResponseWriter, _ *http.Request) {
	a.d.Engine.Pause()
	if err := a.d.Store.Checkpoint(); err != nil {
		a.d.Engine.Resume()
		internalError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
