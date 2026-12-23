package ui

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"golang.org/x/crypto/bcrypt"
)

const (
	sessionCookie = "pk95dyndns_session"
	loginCookie   = "pk95dyndns_login" // the CSRF token of the login form (no session yet)

	sessionIdle = 12 * time.Hour
	sessionMax  = 7 * 24 * time.Hour
	rememberFor = 30 * 24 * time.Hour // "Angemeldet bleiben"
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
	Demo, Remember                          bool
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
	u.render(w, "login", status, loginData{CSRF: token, Username: username, Error: msg, Version: u.c.Version, Tagline: tagline,
		Demo: u.c.Demo, Remember: r.Method == http.MethodPost && r.PostForm.Get("remember") == "1"})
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
	keys := u.loginKeys(r, username)
	if !u.limiter.take(keys...) { // counted before the check: parallel attempts cannot pass the limit
		u.lockedPage(w, r, u.limiter.wait(keys...))
		return
	}
	if !u.checkCredentials(username, password) {
		u.c.Sleep(loginPause)
		u.renderLogin(w, r, http.StatusUnauthorized, username, msgWrong)
		return
	}
	u.limiter.clear(keys...)
	remember := r.PostForm.Get("remember") == "1"
	token := u.sessions.create(u.c.User, remember, u.c.Now()) // a password login confirms the password
	setSessionCookie(w, r, token, remember)
	clearLoginCookie(w, r)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// setSessionCookie: with "Angemeldet bleiben" for 30 days, otherwise until the browser closes.
func setSessionCookie(w http.ResponseWriter, r *http.Request, token string, remember bool) {
	c := &http.Cookie{Name: sessionCookie, Value: token, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Secure: secure(r)}
	if remember {
		c.MaxAge = int(rememberFor / time.Second)
	}
	http.SetCookie(w, c)
}

func clearLoginCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: loginCookie, Value: "", Path: "/login", MaxAge: -1,
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: secure(r)})
}

func (u *UI) handleLogout(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
	if s := u.sessions.get(r); s != nil {
		if err := r.ParseForm(); err != nil || !equal(r.PostForm.Get("csrf_token"), s.csrf) {
			u.errorPage(w, r, 419) // the form ran out: the page of PK95 Design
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

func randomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// ---------------------------------------------------------------- sessions

type session struct {
	user     string
	csrf     string
	created  time.Time
	seen     time.Time
	remember bool // "Angemeldet bleiben": 30 days, kept in the session file across restarts

	// guarded by sessions.mu
	confirmed   time.Time             // the password was given (login or /account/confirm)
	challenge   *webauthn.SessionData // the open passkey registration
	challengeAt time.Time
}

// sessions: the map holds the SHA-256 of the cookie value, not the value. Sessions without
// "Angemeldet bleiben" live in memory only and end with a restart; remembered ones are also kept
// in a file in the data volume (0600, replaced atomically: hash, user, start), so the nightly
// update restart keeps them signed in.
type sessions struct {
	mu    sync.Mutex
	now   func() time.Time
	m     map[[32]byte]*session
	file  string // "": memory only
	login string // what the saved sessions belong to (user and password, see loginCheck)
	check string // bcrypt of login, written with the saved sessions
}

// savedSessions is the session file: the hash of each cookie, never the cookie itself.
type savedSessions struct {
	Check    string         `json:"check"`
	Sessions []savedSession `json:"sessions"`
}

type savedSession struct {
	Hash    string `json:"hash"` // hex SHA-256 of the cookie value
	User    string `json:"user"`
	Created int64  `json:"created"` // Unix seconds
}

func newSessions(now func() time.Time) *sessions {
	return &sessions{now: now, m: map[[32]byte]*session{}}
}

// loginCheck: the login a remembered session belongs to. Another user or password signs all of
// them out. Only a bcrypt of its SHA-256 is saved, never the password.
func loginCheck(c Config) string {
	secret := c.Password
	if c.PasswordHash != "" {
		secret = c.PasswordHash
	}
	h := sha256.Sum256([]byte(strings.ToLower(c.User) + "\x00" + secret))
	return hex.EncodeToString(h[:])
}

// persist loads the remembered sessions of the same login from path (a missing file is no
// error) and keeps the file current from now on. Each restored session gets a new CSRF token;
// expired ones and those of another login are dropped from the file.
func (s *sessions) persist(path, login string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.file, s.login = path, login
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	var saved savedSessions
	if err == nil {
		err = json.Unmarshal(b, &saved)
	}
	if err != nil {
		slog.Warn("sessions: unreadable session file, starting without", "error", err)
		s.saveLocked()
		return
	}
	if saved.Check == "" || bcrypt.CompareHashAndPassword([]byte(saved.Check), []byte(login)) != nil {
		s.saveLocked() // another user or password: forget them
		return
	}
	s.check = saved.Check
	now := s.now()
	for _, x := range saved.Sessions {
		raw, err := hex.DecodeString(x.Hash)
		if err != nil || len(raw) != 32 {
			continue
		}
		sess := &session{user: x.User, csrf: randomToken(), created: time.Unix(x.Created, 0), seen: now, remember: true}
		if !expired(sess, now) {
			s.m[[32]byte(raw)] = sess
		}
	}
	if len(s.m) != len(saved.Sessions) {
		s.saveLocked()
	}
}

// saveLocked writes the remembered sessions (caller holds mu).
func (s *sessions) saveLocked() {
	if s.file == "" {
		return
	}
	if s.check == "" {
		b, err := bcrypt.GenerateFromPassword([]byte(s.login), bcrypt.DefaultCost)
		if err != nil {
			return
		}
		s.check = string(b)
	}
	saved := savedSessions{Check: s.check, Sessions: []savedSession{}}
	for k, v := range s.m {
		if v.remember {
			saved.Sessions = append(saved.Sessions, savedSession{Hash: hex.EncodeToString(k[:]), User: v.user, Created: v.created.Unix()})
		}
	}
	b, _ := json.Marshal(saved)
	if err := writeFile(s.file, b); err != nil {
		slog.Warn("sessions: saving failed", "error", err)
	}
}

// writeFile replaces path with data, readable only by this process's user (0600; written to a
// temporary file in the same directory, synced, then renamed over the old one).
func writeFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// pruneLocked drops expired sessions and reports whether a remembered one was among them.
func (s *sessions) pruneLocked(now time.Time) (rememberedGone bool) {
	for k, v := range s.m {
		if expired(v, now) {
			delete(s.m, k)
			rememberedGone = rememberedGone || v.remember
		}
	}
	return rememberedGone
}

// create starts a session and returns the cookie value; confirmed is the time the password was
// given (zero for a passkey login).
func (s *sessions) create(user string, remember bool, confirmed time.Time) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	changed := s.pruneLocked(now) || remember
	if len(s.m) >= maxSessions { // drop the longest unused
		var oldest [32]byte
		var at time.Time
		for k, v := range s.m {
			if at.IsZero() || v.seen.Before(at) {
				oldest, at = k, v.seen
			}
		}
		changed = changed || s.m[oldest].remember
		delete(s.m, oldest)
	}
	token := randomToken()
	s.m[sha256.Sum256([]byte(token))] = &session{user: user, csrf: randomToken(), created: now, seen: now,
		remember: remember, confirmed: confirmed}
	if changed {
		s.saveLocked()
	}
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
		if sess.remember {
			s.saveLocked()
		}
		return nil
	}
	sess.seen = now
	return sess
}

func (s *sessions) remove(r *http.Request) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return
	}
	key := sha256.Sum256([]byte(c.Value))
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess, ok := s.m[key]; ok {
		delete(s.m, key)
		if sess.remember {
			s.saveLocked()
		}
	}
}

func (s *sessions) setConfirmed(sess *session, at time.Time) {
	s.mu.Lock()
	sess.confirmed = at
	s.mu.Unlock()
}

func (s *sessions) confirmedAt(sess *session) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return sess.confirmed
}

// setChallenge keeps the passkey registration challenge in the session (a newer one replaces it).
func (s *sessions) setChallenge(sess *session, data *webauthn.SessionData, at time.Time) {
	s.mu.Lock()
	sess.challenge, sess.challengeAt = data, at
	s.mu.Unlock()
}

// takeChallenge returns the registration challenge once, if it is not older than 5 minutes.
func (s *sessions) takeChallenge(sess *session, now time.Time) (webauthn.SessionData, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, at := sess.challenge, sess.challengeAt
	sess.challenge = nil
	if c == nil || now.Sub(at) > challengeTTL {
		return webauthn.SessionData{}, false
	}
	return *c, true
}

// expired: remembered sessions end 30 days after the login, the others after 12 hours unused or
// 7 days.
func expired(s *session, now time.Time) bool {
	if s.remember {
		return now.Sub(s.created) > rememberFor
	}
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

// wait: how long until the blocked keys take an attempt again.
func (l *limiter) wait(keys ...string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	var out time.Duration
	for _, k := range keys {
		if h := l.recent(k, now); len(h) >= loginMaxAttempts {
			out = max(out, h[len(h)-loginMaxAttempts].Add(loginDecay).Sub(now))
		}
	}
	return out
}

// take counts an attempt for every key unless one of them is blocked; false: blocked, nothing
// counted. In one step, so that parallel attempts cannot all pass the check before any counts.
func (l *limiter) take(keys ...string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	for _, k := range keys {
		if len(l.recent(k, now)) >= loginMaxAttempts {
			return false
		}
	}
	l.add(now, keys...)
	return true
}

// undo takes back the attempt counted last by take (it succeeded).
func (l *limiter) undo(keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		if h := l.hits[k]; len(h) > 1 {
			l.hits[k] = h[:len(h)-1]
		} else {
			delete(l.hits, k)
		}
	}
}

// add counts an attempt (caller holds mu).
func (l *limiter) add(now time.Time, keys ...string) {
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
