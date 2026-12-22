package ui

// Passkeys as in PK95 Core (ui-kit/README.md → Passkeys, Core v1.38.0): sign-in on the login page
// and a list on /account to add and remove them. On only with PK95_UI_URL, the HTTPS address of
// the interface; without it every passkey path answers 404. Keys, challenges and credentials are
// never logged.

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

const (
	passkeyStoreKey = "ui:passkeys"
	challengeTTL    = 5 * time.Minute  // a challenge is single-use and lives this long
	confirmFor      = 15 * time.Minute // adding and removing need the password confirmed this recently
	maxPasskeyName  = 60
	maxPending      = 1000 // open login challenges (one per login page)

	msgNoPasskeys      = "Passkeys sind hier nicht eingerichtet: Die App braucht dafür ihre Adresse mit HTTPS (PK95_UI_URL)."
	msgPasskeyInvalid  = "Dieser Passkey gilt hier nicht (mehr). Melde dich mit deinem Passwort an und lege ihn neu an."
	msgChallenge       = "Die Anfrage ist abgelaufen. Bitte versuche es noch einmal."
	msgPasskeyName     = "Bitte gib dem Passkey einen Namen mit 1 bis 60 Zeichen."
	msgPasskeyRegister = "Der Passkey ließ sich nicht anlegen. Bitte versuche es noch einmal."
	msgPasskeyTwice    = "Diesen Passkey gibt es hier schon."
	msgPasskeyUnknown  = "Diesen Passkey gibt es nicht."
	msgConfirmFirst    = "Bitte bestätige zuerst dein Passwort."
	msgPasswordWrong   = "Das Passwort ist falsch."
	msgBadRequest      = "Ungültige Anfrage."
	msgDemo            = "In der Demo nicht möglich."
)

// Store keeps the passkeys and the remembered sessions in the app's database (store.Store, in
// the data volume).
type Store interface {
	GetJSON(key string, v any) (bool, error)
	SetJSON(key string, v any) error
}

// storedPasskey: the credential record (id, public key, sign count, flags, transports, AAGUID)
// with its name and times.
type storedPasskey struct {
	Name       string              `json:"name"`
	Credential webauthn.Credential `json:"credential"`
	CreatedAt  int64               `json:"created_at"`
	LastUsedAt int64               `json:"last_used_at"`
}

// passkeyFile: everything under passkeyStoreKey, for the one interface user.
type passkeyFile struct {
	UserHandle []byte          `json:"user_handle"` // stable, random
	Passkeys   []storedPasskey `json:"passkeys"`
}

type pendingChallenge struct {
	data webauthn.SessionData
	at   time.Time
}

type passkeys struct {
	wa    *webauthn.WebAuthn // nil: passkeys are off
	store Store

	mu      sync.Mutex                    // the file and the login challenges
	pending map[[32]byte]pendingChallenge // login challenges by the login cookie
}

func newPasskeys(c Config) *passkeys {
	p := &passkeys{store: c.Store, pending: map[[32]byte]pendingChallenge{}}
	if c.URL == "" || c.Store == nil {
		return p
	}
	rpID, origin, err := passkeyOrigin(c.URL)
	if err != nil {
		slog.Warn("PK95_UI_URL: passkeys stay off", "error", err)
		return p
	}
	wa, err := webauthn.New(&webauthn.Config{RPID: rpID, RPDisplayName: "PK95 DynDNS", RPOrigins: []string{origin}})
	if err != nil {
		slog.Warn("PK95_UI_URL: passkeys stay off", "error", err)
		return p
	}
	p.wa = wa
	return p
}

// passkeyOrigin: relying party id (the host) and the expected origin of PK95_UI_URL. HTTPS only
// (http only for localhost, as browsers allow it there); an IP address cannot have passkeys.
func passkeyOrigin(raw string) (rpID, origin string, err error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return "", "", fmt.Errorf("not an address: %q", raw)
	}
	host := strings.ToLower(u.Hostname())
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && host == "localhost":
	default:
		return "", "", errors.New("needs https://")
	}
	if net.ParseIP(host) != nil {
		return "", "", errors.New("an IP address cannot have passkeys, use a domain name")
	}
	hostport := host
	if port := u.Port(); port != "" && !(u.Scheme == "https" && port == "443") && !(u.Scheme == "http" && port == "80") {
		hostport = net.JoinHostPort(host, port)
	}
	return host, u.Scheme + "://" + hostport, nil
}

func (p *passkeys) on() bool { return p.wa != nil }

// load reads the file (caller holds mu).
func (p *passkeys) load() (passkeyFile, error) {
	var f passkeyFile
	_, err := p.store.GetJSON(passkeyStoreKey, &f)
	return f, err
}

// userOf is the WebAuthn user of the file; it creates the user handle on first use (caller
// holds mu and saves when created is true).
func (p *passkeys) userOf(f *passkeyFile, name string) (user passkeyUser, created bool) {
	if len(f.UserHandle) == 0 {
		f.UserHandle = make([]byte, 32)
		_, _ = rand.Read(f.UserHandle)
		created = true
	}
	user = passkeyUser{id: f.UserHandle, name: name}
	for _, k := range f.Passkeys {
		user.creds = append(user.creds, k.Credential)
	}
	return user, created
}

// putPending keeps a login challenge for the login page with this key; a newer one replaces it.
func (p *passkeys) putPending(key [32]byte, data webauthn.SessionData, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, v := range p.pending {
		if now.Sub(v.at) > challengeTTL {
			delete(p.pending, k)
		}
	}
	if len(p.pending) >= maxPending {
		for k := range p.pending { // full: drop any one
			delete(p.pending, k)
			break
		}
	}
	p.pending[key] = pendingChallenge{data: data, at: now}
}

// takePending returns the login challenge once.
func (p *passkeys) takePending(key [32]byte, now time.Time) (webauthn.SessionData, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c, ok := p.pending[key]
	delete(p.pending, key)
	if !ok || now.Sub(c.at) > challengeTTL {
		return webauthn.SessionData{}, false
	}
	return c.data, true
}

type passkeyUser struct {
	id    []byte
	name  string
	creds []webauthn.Credential
}

func (x passkeyUser) WebAuthnID() []byte                         { return x.id }
func (x passkeyUser) WebAuthnName() string                       { return x.name }
func (x passkeyUser) WebAuthnDisplayName() string                { return x.name }
func (x passkeyUser) WebAuthnCredentials() []webauthn.Credential { return x.creds }

var errUnknownPasskey = errors.New("unknown passkey")

// ---------------------------------------------------------------- login page

// loginKey: the login page's challenge key (its login cookie), if the CSRF header matches it.
func loginKey(r *http.Request) ([32]byte, bool) {
	c, err := r.Cookie(loginCookie)
	if err != nil || c.Value == "" || !equal(r.Header.Get("X-CSRF-Token"), c.Value) {
		return [32]byte{}, false
	}
	return sha256.Sum256([]byte(c.Value)), true
}

// GET /login/passkey/options
func (u *UI) handlePasskeyLoginOptions(w http.ResponseWriter, r *http.Request) {
	if u.c.Demo {
		writeJSON(w, http.StatusForbidden, msgDemo)
		return
	}
	if !u.pk.on() {
		writeJSON(w, http.StatusNotFound, msgNoPasskeys)
		return
	}
	key, ok := loginKey(r)
	if !ok {
		writeJSON(w, http.StatusForbidden, msgExpired)
		return
	}
	assertion, data, err := u.pk.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationPreferred))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, "Interner Fehler.")
		return
	}
	u.pk.putPending(key, *data, u.c.Now())
	writeData(w, http.StatusOK, map[string]any{"options": assertion.Response})
}

// POST /login/passkey {credential, remember}
func (u *UI) handlePasskeyLogin(w http.ResponseWriter, r *http.Request) {
	if u.c.Demo {
		writeJSON(w, http.StatusForbidden, msgDemo)
		return
	}
	if !u.pk.on() {
		writeJSON(w, http.StatusNotFound, msgNoPasskeys)
		return
	}
	key, ok := loginKey(r)
	if !ok {
		writeJSON(w, http.StatusForbidden, msgExpired)
		return
	}
	ipKey := u.ipKey(r)
	if u.limiter.blocked(ipKey) {
		writeJSON(w, http.StatusTooManyRequests, msgTooMany)
		return
	}
	var in struct {
		Credential json.RawMessage `json:"credential"`
		Remember   bool            `json:"remember"`
	}
	if !readJSON(w, r, &in) {
		writeJSON(w, http.StatusUnprocessableEntity, msgBadRequest)
		return
	}
	now := u.c.Now()
	data, ok := u.pk.takePending(key, now)
	if !ok {
		writeJSON(w, http.StatusUnprocessableEntity, msgChallenge)
		return
	}
	if !u.limiter.take(ipKey) { // counted before the check (parallel attempts)
		writeJSON(w, http.StatusTooManyRequests, msgTooMany)
		return
	}
	if !u.verifyPasskeyLogin(data, in.Credential, now) {
		u.c.Sleep(loginPause)
		writeJSON(w, http.StatusUnprocessableEntity, msgPasskeyInvalid)
		return
	}
	u.limiter.clear(ipKey)
	token := u.sessions.create(u.c.User, in.Remember, time.Time{}) // a passkey does not confirm the password
	setSessionCookie(w, r, token, in.Remember)
	clearLoginCookie(w, r)
	writeData(w, http.StatusOK, map[string]string{"redirect": "/"})
}

// verifyPasskeyLogin checks the assertion (origin, rp id, challenge, signature, counter) and
// stores the new counter and last use.
func (u *UI) verifyPasskeyLogin(data webauthn.SessionData, raw []byte, now time.Time) bool {
	parsed, err := protocol.ParseCredentialRequestResponseBytes(raw)
	if err != nil {
		return false
	}
	p := u.pk
	p.mu.Lock()
	defer p.mu.Unlock()
	f, err := p.load()
	if err != nil || len(f.UserHandle) == 0 {
		return false
	}
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		if !bytes.Equal(userHandle, f.UserHandle) {
			return nil, errUnknownPasskey
		}
		user, _ := p.userOf(&f, u.c.User)
		return user, nil
	}
	_, cred, err := p.wa.ValidatePasskeyLogin(handler, data, parsed)
	if err != nil || cred.Authenticator.CloneWarning {
		return false
	}
	for i := range f.Passkeys {
		if bytes.Equal(f.Passkeys[i].Credential.ID, cred.ID) {
			f.Passkeys[i].Credential = *cred
			f.Passkeys[i].LastUsedAt = now.Unix()
			if err := p.store.SetJSON(passkeyStoreKey, f); err != nil {
				slog.Warn("passkeys: saving failed", "error", err)
				return false
			}
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- /account

// accountSession: the session of an /account/* request with its CSRF token, or an answer.
func (u *UI) accountSession(w http.ResponseWriter, r *http.Request) *session {
	s := u.sessions.get(r)
	if s == nil {
		writeJSON(w, http.StatusUnauthorized, "Nicht angemeldet.")
		return nil
	}
	if !equal(r.Header.Get("X-CSRF-Token"), s.csrf) {
		writeJSON(w, http.StatusForbidden, "Die Sitzung ist abgelaufen. Bitte die Seite neu laden.")
		return nil
	}
	return s
}

// passkeySession: accountSession plus passkeys on and, when confirm is set, the password
// confirmed in the last 15 minutes (423 otherwise).
func (u *UI) passkeySession(w http.ResponseWriter, r *http.Request, confirm bool) *session {
	s := u.accountSession(w, r)
	if s == nil {
		return nil
	}
	if u.c.Demo { // demo mode: no passkeys, adding and removing refused
		writeJSON(w, http.StatusForbidden, msgDemo)
		return nil
	}
	if !u.pk.on() {
		writeJSON(w, http.StatusNotFound, msgNoPasskeys)
		return nil
	}
	if confirm && u.c.Now().Sub(u.sessions.confirmedAt(s)) > confirmFor {
		writeJSON(w, http.StatusLocked, msgConfirmFirst)
		return nil
	}
	return s
}

type passkeyOut struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Authenticator string `json:"authenticator"`
	CreatedAt     int64  `json:"created_at"`
	LastUsedAt    int64  `json:"last_used_at"`
}

func passkeyJSON(k storedPasskey) passkeyOut {
	return passkeyOut{ID: base64.RawURLEncoding.EncodeToString(k.Credential.ID), Name: k.Name,
		Authenticator: authenticatorName(k.Credential.Authenticator.AAGUID), CreatedAt: k.CreatedAt, LastUsedAt: k.LastUsedAt}
}

// GET /account/passkeys
func (u *UI) handlePasskeyList(w http.ResponseWriter, r *http.Request) {
	if u.c.Demo { // demo mode: the list shows none
		if u.accountSession(w, r) != nil {
			writeData(w, http.StatusOK, []passkeyOut{})
		}
		return
	}
	if u.passkeySession(w, r, false) == nil {
		return
	}
	u.pk.mu.Lock()
	f, err := u.pk.load()
	u.pk.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, "Interner Fehler.")
		return
	}
	out := []passkeyOut{}
	for _, k := range f.Passkeys {
		out = append(out, passkeyJSON(k))
	}
	writeData(w, http.StatusOK, out)
}

// GET /account/passkeys/options
func (u *UI) handlePasskeyRegisterOptions(w http.ResponseWriter, r *http.Request) {
	s := u.passkeySession(w, r, true)
	if s == nil {
		return
	}
	p := u.pk
	p.mu.Lock()
	f, err := p.load()
	if err != nil {
		p.mu.Unlock()
		writeJSON(w, http.StatusInternalServerError, "Interner Fehler.")
		return
	}
	user, created := p.userOf(&f, u.c.User)
	if created {
		err = p.store.SetJSON(passkeyStoreKey, f)
	}
	p.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, "Interner Fehler.")
		return
	}
	var exclude []protocol.CredentialDescriptor
	for i := range user.creds {
		exclude = append(exclude, user.creds[i].Descriptor())
	}
	creation, data, err := p.wa.BeginRegistration(user,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationPreferred,
		}),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
		webauthn.WithExclusions(exclude))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, "Interner Fehler.")
		return
	}
	u.sessions.setChallenge(s, data, u.c.Now())
	writeData(w, http.StatusOK, map[string]any{"options": creation.Response})
}

// POST /account/passkeys {name, credential}
func (u *UI) handlePasskeyRegister(w http.ResponseWriter, r *http.Request) {
	s := u.passkeySession(w, r, true)
	if s == nil {
		return
	}
	var in struct {
		Name       string          `json:"name"`
		Credential json.RawMessage `json:"credential"`
	}
	if !readJSON(w, r, &in) {
		writeJSON(w, http.StatusUnprocessableEntity, msgBadRequest)
		return
	}
	name := strings.TrimSpace(in.Name)
	if n := utf8.RuneCountInString(name); n < 1 || n > maxPasskeyName {
		writeJSON(w, http.StatusUnprocessableEntity, msgPasskeyName)
		return
	}
	now := u.c.Now()
	data, ok := u.sessions.takeChallenge(s, now)
	if !ok {
		writeJSON(w, http.StatusUnprocessableEntity, msgChallenge)
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(in.Credential)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, msgPasskeyRegister)
		return
	}
	p := u.pk
	p.mu.Lock()
	defer p.mu.Unlock()
	f, err := p.load()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, "Interner Fehler.")
		return
	}
	user, _ := p.userOf(&f, u.c.User)
	cred, err := p.wa.CreateCredential(user, data, parsed)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, msgPasskeyRegister)
		return
	}
	for _, k := range f.Passkeys {
		if bytes.Equal(k.Credential.ID, cred.ID) {
			writeJSON(w, http.StatusUnprocessableEntity, msgPasskeyTwice)
			return
		}
	}
	k := storedPasskey{Name: name, Credential: *cred, CreatedAt: now.Unix()}
	f.Passkeys = append(f.Passkeys, k)
	if err := p.store.SetJSON(passkeyStoreKey, f); err != nil {
		writeJSON(w, http.StatusInternalServerError, "Interner Fehler.")
		return
	}
	writeData(w, http.StatusCreated, passkeyJSON(k))
}

// DELETE /account/passkeys/{id}
func (u *UI) handlePasskeyDelete(w http.ResponseWriter, r *http.Request) {
	if u.passkeySession(w, r, true) == nil {
		return
	}
	id, err := base64.RawURLEncoding.DecodeString(r.PathValue("id"))
	if err != nil || len(id) == 0 {
		writeJSON(w, http.StatusNotFound, msgPasskeyUnknown)
		return
	}
	p := u.pk
	p.mu.Lock()
	defer p.mu.Unlock()
	f, err := p.load()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, "Interner Fehler.")
		return
	}
	for i, k := range f.Passkeys {
		if bytes.Equal(k.Credential.ID, id) {
			f.Passkeys = append(f.Passkeys[:i], f.Passkeys[i+1:]...)
			if err := p.store.SetJSON(passkeyStoreKey, f); err != nil {
				writeJSON(w, http.StatusInternalServerError, "Interner Fehler.")
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	writeJSON(w, http.StatusNotFound, msgPasskeyUnknown)
}

// POST /account/confirm {password}: the password for the next 15 minutes of adding and removing.
func (u *UI) handleConfirm(w http.ResponseWriter, r *http.Request) {
	s := u.accountSession(w, r)
	if s == nil {
		return
	}
	keys := u.loginKeys(r, u.c.User)
	if u.limiter.blocked(keys...) {
		writeJSON(w, http.StatusTooManyRequests, msgTooMany)
		return
	}
	var in struct {
		Password string `json:"password"`
	}
	if !readJSON(w, r, &in) {
		writeJSON(w, http.StatusUnprocessableEntity, msgPasswordWrong)
		return
	}
	if !u.limiter.take(keys...) { // counted before the check (parallel attempts)
		writeJSON(w, http.StatusTooManyRequests, msgTooMany)
		return
	}
	if !u.checkCredentials(u.c.User, in.Password) {
		u.c.Sleep(loginPause)
		writeJSON(w, http.StatusUnprocessableEntity, msgPasswordWrong)
		return
	}
	u.limiter.undo(keys...) // a right password uses up no attempt
	u.sessions.setConfirmed(s, u.c.Now())
	w.WriteHeader(http.StatusNoContent)
}

// ---------------------------------------------------------------- helpers

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
	return json.NewDecoder(r.Body).Decode(v) == nil
}

func writeData(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// authenticatorName: the provider of well-known passkeys by AAGUID, "" otherwise.
func authenticatorName(aaguid []byte) string {
	if len(aaguid) != 16 {
		return ""
	}
	h := hex.EncodeToString(aaguid)
	return knownAuthenticators[h[0:8]+"-"+h[8:12]+"-"+h[12:16]+"-"+h[16:20]+"-"+h[20:]]
}

var knownAuthenticators = map[string]string{
	"fbfc3007-154e-4ecc-8c0b-6e020557d7bd": "iCloud-Schlüsselbund",
	"ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4": "Google Passwortmanager",
	"adce0002-35bc-c60a-648b-0b25f1f05503": "Chrome auf dem Mac",
	"08987058-cadc-4b81-b6e1-30de50dcbe96": "Windows Hello",
	"9ddd1817-af5a-4672-a2b9-3e3dd95000a9": "Windows Hello",
	"6028b017-b1d4-4c02-b4b3-afcdafc96bb2": "Windows Hello",
	"bada5566-a7aa-401f-bd96-45619a55120d": "1Password",
	"d548826e-79b4-db40-a3d8-11116f7e8349": "Bitwarden",
	"50726f74-6f6e-5061-7373-50726f746f6e": "Proton Pass",
}
