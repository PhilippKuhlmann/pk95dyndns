package ui

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	sessionCookie = "pk95dyndns_session"
	loginCookie   = "pk95dyndns_login" // the CSRF token of the login form (no session yet)

	sessionIdle = 12 * time.Hour
	sessionMax  = 7 * 24 * time.Hour
	maxSessions = 64

	// As PK95 Core: failed logins within loginDecay before logins are refused, counted per
	// client IP and per user name; a pause after every failed one.
	loginMaxAttempts = 8
	loginDecay       = 10 * time.Minute
	loginPause       = 800 * time.Millisecond

	msgWrong    = "Benutzername oder Passwort ist falsch."
	msgTooMany  = "Zu viele Fehlversuche. Bitte in einigen Minuten erneut versuchen."
	msgExpired  = "Die Sitzung ist abgelaufen. Bitte erneut anmelden."
	maxFormBody = 64 << 10
)

// tagline: the line under the login card (the app's summary in Core's catalog).
const tagline = "Hält DynDNS-Einträge (IPv4 und IPv6) bei spDYN, Cloudflare, IPv64, deSEC, DuckDNS und weiteren Anbietern automatisch aktuell."

// ---------------------------------------------------------------- login and logout

type loginData struct {
	CSRF, Username, Error, Version, Tagline string
}

func (u *UI) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if u.sessions.get(r) != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	u.renderLogin(w, r, http.StatusOK, "", "")
}

// renderLogin shows the login form with a fresh CSRF token (double submit: cookie and field).
func (u *UI) renderLogin(w http.ResponseWriter, r *http.Request, status int, username, msg string) {
	token := randomToken()
	http.SetCookie(w, &http.Cookie{Name: loginCookie, Value: token, Path: "/login", MaxAge: 3600,
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: secure(r)})
	u.render(w, u.login, status, loginData{CSRF: token, Username: username, Error: msg, Version: u.c.Version, Tagline: tagline})
}

func (u *UI) handleLogin(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
	if err := r.ParseForm(); err != nil {
		u.renderLogin(w, r, http.StatusBadRequest, "", msgExpired)
		return
	}
	username := strings.TrimSpace(r.PostForm.Get("username"))
	password := r.PostForm.Get("password")
	if c, err := r.Cookie(loginCookie); err != nil || !equal(r.PostForm.Get("csrf_token"), c.Value) {
		u.renderLogin(w, r, http.StatusForbidden, username, msgExpired)
		return
	}
	keys := []string{"ip:" + clientIP(r), "user:" + strings.ToLower(username)}
	if u.limiter.blocked(keys...) {
		u.renderLogin(w, r, http.StatusTooManyRequests, username, msgTooMany)
		return
	}
	if !u.checkCredentials(username, password) {
		u.limiter.hit(keys...)
		u.c.Sleep(loginPause)
		u.renderLogin(w, r, http.StatusUnauthorized, username, msgWrong)
		return
	}
	u.limiter.clear(keys...)
	token := u.sessions.create(u.c.User)
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: token, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Secure: secure(r)})
	http.SetCookie(w, &http.Cookie{Name: loginCookie, Value: "", Path: "/login", MaxAge: -1,
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: secure(r)})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (u *UI) handleLogout(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
	if s := u.sessions.get(r); s != nil {
		if err := r.ParseForm(); err != nil || !equal(r.PostForm.Get("csrf_token"), s.csrf) {
			http.Error(w, "Ungültige Anfrage.", http.StatusForbidden)
			return
		}
		u.sessions.remove(r)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Secure: secure(r)})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// checkCredentials compares user and password in constant time; both are always checked.
func (u *UI) checkCredentials(username, password string) bool {
	userOK := equal(strings.ToLower(username), strings.ToLower(u.c.User))
	var passOK bool
	if u.c.PasswordHash != "" {
		passOK = bcrypt.CompareHashAndPassword([]byte(u.c.PasswordHash), []byte(password)) == nil
	} else {
		passOK = equal(password, u.c.Password)
	}
	return userOK && passOK
}

// equal compares in constant time (over SHA-256, so the length does not leak); an empty
// expected value never matches.
func equal(got, want string) bool {
	hg, hw := sha256.Sum256([]byte(got)), sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(hg[:], hw[:]) == 1 && want != ""
}

// secure: the cookies get the Secure flag behind HTTPS (directly or through a proxy).
func secure(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// clientIP is the peer address; X-Forwarded-For is not trusted (anyone can set it).
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func randomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// ---------------------------------------------------------------- sessions

type session struct {
	user    string
	csrf    string
	created time.Time
	seen    time.Time
}

// sessions live in memory (a restart signs everybody out); the map holds the SHA-256 of the
// cookie value, not the value.
type sessions struct {
	mu  sync.Mutex
	now func() time.Time
	m   map[[32]byte]*session
}

func newSessions(now func() time.Time) *sessions {
	return &sessions{now: now, m: map[[32]byte]*session{}}
}

// create starts a session and returns the cookie value.
func (s *sessions) create(user string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for k, v := range s.m {
		if expired(v, now) {
			delete(s.m, k)
		}
	}
	if len(s.m) >= maxSessions { // drop the longest unused
		var oldest [32]byte
		var at time.Time
		for k, v := range s.m {
			if at.IsZero() || v.seen.Before(at) {
				oldest, at = k, v.seen
			}
		}
		delete(s.m, oldest)
	}
	token := randomToken()
	s.m[sha256.Sum256([]byte(token))] = &session{user: user, csrf: randomToken(), created: now, seen: now}
	return token
}

// get returns the request's valid session (and marks it as used), or nil.
func (s *sessions) get(r *http.Request) *session {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return nil
	}
	key := sha256.Sum256([]byte(c.Value))
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.m[key]
	if !ok {
		return nil
	}
	now := s.now()
	if expired(sess, now) {
		delete(s.m, key)
		return nil
	}
	sess.seen = now
	return sess
}

func (s *sessions) remove(r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.mu.Lock()
		delete(s.m, sha256.Sum256([]byte(c.Value)))
		s.mu.Unlock()
	}
}

func expired(s *session, now time.Time) bool {
	return now.Sub(s.seen) > sessionIdle || now.Sub(s.created) > sessionMax
}

// ---------------------------------------------------------------- failed logins

type limiter struct {
	mu   sync.Mutex
	now  func() time.Time
	hits map[string][]time.Time
}

func newLimiter(now func() time.Time) *limiter {
	return &limiter{now: now, hits: map[string][]time.Time{}}
}

// recent drops the hits older than loginDecay (caller holds mu).
func (l *limiter) recent(key string, now time.Time) []time.Time {
	var kept []time.Time
	for _, t := range l.hits[key] {
		if now.Sub(t) < loginDecay {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(l.hits, key)
	} else {
		l.hits[key] = kept
	}
	return kept
}

func (l *limiter) blocked(keys ...string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	for _, k := range keys {
		if len(l.recent(k, now)) >= loginMaxAttempts {
			return true
		}
	}
	return false
}

func (l *limiter) hit(keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(l.hits) > 10000 { // many user names: forget the stale ones
		for k := range l.hits {
			l.recent(k, now)
		}
	}
	for _, k := range keys {
		l.hits[k] = append(l.recent(k, now), now)
	}
}

func (l *limiter) clear(keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		delete(l.hits, k)
	}
}
