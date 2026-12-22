package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"pk95dyndns/internal/config"
	"pk95dyndns/internal/engine"
	"pk95dyndns/internal/fritzbox"
	"pk95dyndns/internal/ipdetect"
	"pk95dyndns/internal/netx"
	"pk95dyndns/internal/provider"
	"pk95dyndns/internal/store"
)

// ---------------------------------------------------------------- providers

func (a *API) handleProviders(w http.ResponseWriter, _ *http.Request) {
	out := []provider.Info{}
	all := a.d.Engine.Providers()
	for _, p := range provider.Registry(nil) { // registry order = display order
		if pp, ok := all[p.Info().ID]; ok {
			out = append(out, pp.Info())
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) provider(id string) (provider.Provider, bool) {
	p, ok := a.d.Engine.Providers()[id]
	return p, ok
}

// ---------------------------------------------------------------- accounts

type secretFlag struct {
	Set bool `json:"set"`
}

type accountOut struct {
	ID           int64                 `json:"id"`
	Name         string                `json:"name"`
	Provider     string                `json:"provider"`
	Config       map[string]string     `json:"config"`
	Secrets      map[string]secretFlag `json:"secrets"`
	State        string                `json:"state"`
	StateMessage string                `json:"state_message"`
	StateAt      int64                 `json:"state_at"`
	Entries      int                   `json:"entries"`
	CreatedAt    int64                 `json:"created_at"`
	UpdatedAt    int64                 `json:"updated_at"`
}

func (a *API) accountJSON(acc *store.Account, entries int) accountOut {
	out := accountOut{ID: acc.ID, Name: acc.Name, Provider: acc.Provider, Config: map[string]string{},
		Secrets: map[string]secretFlag{}, State: acc.State, StateMessage: acc.StateMessage, StateAt: acc.StateAt,
		Entries: entries, CreatedAt: acc.CreatedAt, UpdatedAt: acc.UpdatedAt}
	if p, ok := a.provider(acc.Provider); ok {
		for _, f := range p.Info().AccountFields {
			if f.Secret {
				out.Secrets[f.Key] = secretFlag{Set: acc.Secrets[f.Key] != ""}
			} else {
				out.Config[f.Key] = acc.Config[f.Key]
			}
		}
	}
	if acc.SecretsError && out.StateMessage == "" {
		out.StateMessage = "Die Zugangsdaten können nicht entschlüsselt werden. Bitte neu eingeben."
	}
	return out
}

func (a *API) handleAccounts(w http.ResponseWriter, _ *http.Request) {
	accts, err := a.d.Store.Accounts()
	if err != nil {
		internalError(w, err)
		return
	}
	counts, err := a.d.Store.EntryCounts()
	if err != nil {
		internalError(w, err)
		return
	}
	out := []accountOut{}
	for _, acc := range accts {
		out = append(out, a.accountJSON(acc, counts[acc.ID]))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) loadAccount(w http.ResponseWriter, r *http.Request) (*store.Account, bool) {
	id, ok := pathID(w, r)
	if !ok {
		return nil, false
	}
	acc, err := a.d.Store.Account(id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "Das Konto gibt es nicht.")
		return nil, false
	}
	if err != nil {
		internalError(w, err)
		return nil, false
	}
	return acc, true
}

func (a *API) handleAccount(w http.ResponseWriter, r *http.Request) {
	acc, ok := a.loadAccount(w, r)
	if !ok {
		return
	}
	counts, _ := a.d.Store.EntryCounts()
	writeJSON(w, http.StatusOK, a.accountJSON(acc, counts[acc.ID]))
}

type accountIn struct {
	Name     *string                    `json:"name"`
	Provider *string                    `json:"provider"`
	Config   map[string]any             `json:"config"`
	Secrets  map[string]json.RawMessage `json:"secrets"`
}

// parseSecrets: string → set, null → clear, anything else (e.g. {"set": true}) → unchanged.
func parseSecrets(in map[string]json.RawMessage, errs map[string]string) map[string]*string {
	out := map[string]*string{}
	for k, raw := range in {
		s := strings.TrimSpace(string(raw))
		switch {
		case s == "null":
			out[k] = nil
		case strings.HasPrefix(s, `"`):
			var v string
			if json.Unmarshal(raw, &v) != nil {
				errs["secrets."+k] = "Text erwartet."
				continue
			}
			v = strings.TrimSpace(v)
			out[k] = &v
		case strings.HasPrefix(s, "{"):
			// the {"set": …} marker from GET: keep the stored value
		default:
			errs["secrets."+k] = "Text erwartet."
		}
	}
	return out
}

func parseConfig(in map[string]any, errs map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range in {
		switch s := v.(type) {
		case string:
			out[k] = strings.TrimSpace(s)
		case nil:
			out[k] = ""
		default:
			errs["config."+k] = "Text erwartet."
		}
	}
	return out
}

func validName(name string, errs map[string]string) {
	if n := len([]rune(name)); n < 1 || n > 60 {
		errs["name"] = "1 bis 60 Zeichen."
	}
}

func (a *API) handleAccountCreate(w http.ResponseWriter, r *http.Request) {
	var in accountIn
	if !decode(w, r, &in) {
		return
	}
	errs := map[string]string{}
	name := ""
	if in.Name != nil {
		name = strings.TrimSpace(*in.Name)
	}
	validName(name, errs)
	var p provider.Provider
	if in.Provider == nil {
		errs["provider"] = "Pflichtfeld."
	} else if pp, ok := a.provider(*in.Provider); !ok {
		errs["provider"] = "Unbekannter Anbieter."
	} else {
		p = pp
	}
	cfg := parseConfig(in.Config, errs)
	sec := parseSecrets(in.Secrets, errs)
	if p != nil {
		for k, v := range provider.ValidateAccount(p.Info(), cfg, sec, nil) {
			errs[k] = v
		}
	}
	if _, bad := errs["name"]; !bad {
		if taken, err := a.d.Store.AccountNameTaken(name, 0); err != nil {
			internalError(w, err)
			return
		} else if taken {
			errs["name"] = "Diesen Namen hat schon ein anderes Konto."
		}
	}
	if len(errs) > 0 {
		writeFields(w, errs)
		return
	}
	acc := &store.Account{Name: name, Provider: *in.Provider, Config: cleanConfig(p.Info(), cfg), Secrets: map[string]string{}}
	for k, v := range sec {
		if v != nil && *v != "" {
			acc.Secrets[k] = *v
		}
	}
	if err := a.d.Store.CreateAccount(acc, a.nowMS()); err != nil {
		internalError(w, err)
		return
	}
	a.d.Engine.RegisterSecrets(acc)
	writeJSON(w, http.StatusCreated, a.accountJSON(acc, 0))
}

// cleanConfig keeps only the declared non-secret fields, with select defaults filled in.
func cleanConfig(info provider.Info, cfg map[string]string) map[string]string {
	out := map[string]string{}
	for _, f := range info.AccountFields {
		if f.Secret {
			continue
		}
		v := cfg[f.Key]
		if v == "" {
			if d, ok := f.Default.(string); ok {
				v = d
			}
		}
		if v != "" {
			out[f.Key] = v
		}
	}
	return out
}

func (a *API) handleAccountUpdate(w http.ResponseWriter, r *http.Request) {
	acc, ok := a.loadAccount(w, r)
	if !ok {
		return
	}
	var in accountIn
	if !decode(w, r, &in) {
		return
	}
	errs := map[string]string{}
	p, _ := a.provider(acc.Provider)
	if in.Provider != nil && *in.Provider != acc.Provider {
		errs["provider"] = "Der Anbieter eines Kontos kann nicht geändert werden."
	}
	name := acc.Name
	if in.Name != nil {
		name = strings.TrimSpace(*in.Name)
		validName(name, errs)
	}
	cfg := acc.Config
	if in.Config != nil {
		cfg = parseConfig(in.Config, errs)
	}
	sec := parseSecrets(in.Secrets, errs)
	have := map[string]bool{}
	for k, v := range acc.Secrets {
		have[k] = v != ""
	}
	if p != nil {
		for k, v := range provider.ValidateAccount(p.Info(), cfg, sec, have) {
			errs[k] = v
		}
	}
	if _, bad := errs["name"]; !bad && name != acc.Name {
		if taken, err := a.d.Store.AccountNameTaken(name, acc.ID); err != nil {
			internalError(w, err)
			return
		} else if taken {
			errs["name"] = "Diesen Namen hat schon ein anderes Konto."
		}
	}
	if len(errs) > 0 {
		writeFields(w, errs)
		return
	}
	credsChanged := in.Config != nil || len(sec) > 0
	acc.Name = name
	if p != nil {
		acc.Config = cleanConfig(p.Info(), cfg)
	}
	if acc.SecretsError {
		acc.Secrets, acc.SecretsError = map[string]string{}, false
	}
	for k, v := range sec {
		if v == nil || *v == "" {
			delete(acc.Secrets, k)
		} else {
			acc.Secrets[k] = *v
		}
	}
	now := a.nowMS()
	acc.UpdatedAt = bump(acc.UpdatedAt, now)
	if credsChanged {
		acc.State, acc.StateMessage, acc.StateAt, acc.PausedUntil = "ok", "", 0, 0
	}
	if err := a.d.Store.SaveAccount(acc); err != nil {
		internalError(w, err)
		return
	}
	if credsChanged {
		if err := a.d.Store.UnblockAccountEntries(acc.ID, now); err != nil {
			internalError(w, err)
			return
		}
		a.d.Engine.Trigger()
	}
	a.d.Engine.RegisterSecrets(acc)
	counts, _ := a.d.Store.EntryCounts()
	writeJSON(w, http.StatusOK, a.accountJSON(acc, counts[acc.ID]))
}

func (a *API) handleAccountDelete(w http.ResponseWriter, r *http.Request) {
	acc, ok := a.loadAccount(w, r)
	if !ok {
		return
	}
	counts, err := a.d.Store.EntryCounts()
	if err != nil {
		internalError(w, err)
		return
	}
	if n := counts[acc.ID]; n > 0 {
		noun := "Einträgen"
		if n == 1 {
			noun = "Eintrag"
		}
		writeError(w, http.StatusConflict, fmt.Sprintf("Das Konto wird von %d %s verwendet.", n, noun))
		return
	}
	if err := a.d.Store.DeleteAccount(acc.ID); err != nil {
		internalError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) handleAccountTest(w http.ResponseWriter, r *http.Request) {
	acc, ok := a.loadAccount(w, r)
	if !ok {
		return
	}
	if !a.limited(w, "test:"+strconv.FormatInt(acc.ID, 10), 10*time.Second) {
		return
	}
	p, ok := a.provider(acc.Provider)
	if !ok {
		writeError(w, http.StatusConflict, "Unbekannter Anbieter.")
		return
	}
	if acc.SecretsError {
		f := false
		writeJSON(w, http.StatusOK, provider.TestResult{OK: &f, Code: "config",
			Message: "Die Zugangsdaten können nicht entschlüsselt werden. Bitte neu eingeben."})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	res := p.Test(ctx, a.d.Engine.Client(), provider.Request{Config: acc.Config, Secrets: acc.Secrets})
	res.Message = a.d.Engine.Redactor().Redact(res.Message)
	writeJSON(w, http.StatusOK, res)
}

// ---------------------------------------------------------------- entries

type entryOut struct {
	ID            int64          `json:"id"`
	Hostname      string         `json:"hostname"`
	AccountID     int64          `json:"account_id"`
	Provider      string         `json:"provider"`
	IPVersion     string         `json:"ip_version"`
	IPv6Mode      string         `json:"ipv6_mode"`
	IPv6IID       string         `json:"ipv6_iid"`
	Options       map[string]any `json:"options"`
	Enabled       bool           `json:"enabled"`
	State         string         `json:"state"`
	BlockReason   string         `json:"block_reason"`
	Target        map[string]any `json:"target"`
	LastIPv4      string         `json:"last_ipv4"`
	LastIPv6      string         `json:"last_ipv6"`
	LastUpdateAt  int64          `json:"last_update_at"`
	LastAttemptAt int64          `json:"last_attempt_at"`
	NextAttemptAt int64          `json:"next_attempt_at"`
	FailCount     int            `json:"fail_count"`
	LastError     string         `json:"last_error"`
	CreatedAt     int64          `json:"created_at"`
	UpdatedAt     int64          `json:"updated_at"`
}

func (a *API) entryJSON(en *store.Entry, providerID string) entryOut {
	v4, v6 := a.d.Engine.Target(en)
	opts := en.Options
	if opts == nil {
		opts = map[string]any{}
	}
	return entryOut{ID: en.ID, Hostname: en.Hostname, AccountID: en.AccountID, Provider: providerID,
		IPVersion: en.IPVersion, IPv6Mode: en.IPv6Mode, IPv6IID: en.IPv6IID, Options: opts, Enabled: en.Enabled,
		State: en.State, BlockReason: en.BlockReason, Target: map[string]any{"ipv4": v4, "ipv6": v6},
		LastIPv4: en.LastIPv4, LastIPv6: en.LastIPv6, LastUpdateAt: en.LastUpdateAt, LastAttemptAt: en.LastAttemptAt,
		NextAttemptAt: en.NextAttemptAt, FailCount: en.FailCount, LastError: en.LastError,
		CreatedAt: en.CreatedAt, UpdatedAt: en.UpdatedAt}
}

func (a *API) providerOf(accountID int64) string {
	acc, err := a.d.Store.Account(accountID)
	if err != nil {
		return ""
	}
	return acc.Provider
}

func (a *API) handleEntries(w http.ResponseWriter, r *http.Request) {
	f := store.EntryFilter{State: r.URL.Query().Get("state")}
	if v := r.URL.Query().Get("account_id"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			writeFields(w, map[string]string{"account_id": "Ungültige Zahl."})
			return
		}
		f.AccountID = id
	}
	entries, err := a.d.Store.Entries(f)
	if err != nil {
		internalError(w, err)
		return
	}
	accts, err := a.d.Store.Accounts()
	if err != nil {
		internalError(w, err)
		return
	}
	prov := map[int64]string{}
	for _, acc := range accts {
		prov[acc.ID] = acc.Provider
	}
	out := []entryOut{}
	for _, en := range entries {
		out = append(out, a.entryJSON(en, prov[en.AccountID]))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) loadEntry(w http.ResponseWriter, r *http.Request) (*store.Entry, bool) {
	id, ok := pathID(w, r)
	if !ok {
		return nil, false
	}
	en, err := a.d.Store.Entry(id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "Den Eintrag gibt es nicht.")
		return nil, false
	}
	if err != nil {
		internalError(w, err)
		return nil, false
	}
	return en, true
}

func (a *API) handleEntry(w http.ResponseWriter, r *http.Request) {
	en, ok := a.loadEntry(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, a.entryJSON(en, a.providerOf(en.AccountID)))
}

type entryIn struct {
	Hostname  *string        `json:"hostname"`
	AccountID *int64         `json:"account_id"`
	IPVersion *string        `json:"ip_version"`
	IPv6Mode  *string        `json:"ipv6_mode"`
	IPv6IID   *string        `json:"ipv6_iid"`
	Options   map[string]any `json:"options"`
	Enabled   *bool          `json:"enabled"`
}

// applyEntry merges in into en (missing fields keep en's values) and validates. It returns
// the account's provider id.
func (a *API) applyEntry(en *store.Entry, in entryIn, create bool) (string, map[string]string, error) {
	errs := map[string]string{}
	if in.Hostname != nil {
		en.Hostname = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(*in.Hostname)), ".")
	}
	if in.AccountID != nil {
		en.AccountID = *in.AccountID
	}
	if in.IPVersion != nil {
		en.IPVersion = *in.IPVersion
	}
	if in.IPv6Mode != nil {
		en.IPv6Mode = *in.IPv6Mode
	}
	if in.IPv6IID != nil {
		en.IPv6IID = strings.TrimSpace(*in.IPv6IID)
	}
	if in.Enabled != nil {
		en.Enabled = *in.Enabled
	}
	if en.IPVersion == "" {
		en.IPVersion = "ipv4"
	}
	if en.IPv6Mode == "" {
		en.IPv6Mode = "host"
	}

	var info provider.Info
	providerID := ""
	acc, err := a.d.Store.Account(en.AccountID)
	switch {
	case errors.Is(err, store.ErrNotFound) || en.AccountID == 0:
		errs["account_id"] = "Das Konto gibt es nicht."
	case err != nil:
		return "", nil, err
	default:
		providerID = acc.Provider
		if p, ok := a.provider(acc.Provider); ok {
			info = p.Info()
		}
	}

	switch {
	case en.Hostname == "":
		errs["hostname"] = "Pflichtfeld."
	case strings.ContainsFunc(en.Hostname, func(r rune) bool { return r > 127 }):
		errs["hostname"] = "Umlaut-Domains bitte als Punycode (xn--…) angeben."
	case !provider.ValidHostname(en.Hostname):
		errs["hostname"] = "Kein gültiger vollständiger Hostname (z. B. home.example.com)."
	case info.HostSuffix != "" && !strings.HasSuffix(en.Hostname, info.HostSuffix):
		errs["hostname"] = "Der Hostname muss auf " + info.HostSuffix + " enden."
	}
	if _, bad := errs["hostname"]; !bad && providerID != "" {
		if taken, err := a.d.Store.HostnameTaken(providerID, en.Hostname, en.ID); err != nil {
			return "", nil, err
		} else if taken {
			errs["hostname"] = "Diesen Namen gibt es bei diesem Anbieter schon."
		}
	}
	if !slices.Contains([]string{"ipv4", "ipv6", "both"}, en.IPVersion) {
		errs["ip_version"] = "Erlaubt: ipv4, ipv6, both."
	} else if providerID != "" && !slices.Contains(info.IPVersions, en.IPVersion) {
		errs["ip_version"] = "Dieser Anbieter unterstützt diese Auswahl nicht."
	}
	if en.IPVersion == "ipv4" {
		en.IPv6Mode, en.IPv6IID = "host", ""
	} else {
		switch en.IPv6Mode {
		case "host":
			en.IPv6IID = ""
		case "prefix":
			if en.IPv6IID == "" {
				errs["ipv6_iid"] = "Pflichtfeld bei „Präfix + Interface-ID“."
			} else if iid, err := netx.ParseIID(en.IPv6IID); err != nil {
				errs["ipv6_iid"] = "Ungültige Interface-ID (Format ::1234:5678:9abc:def0, die oberen 64 Bit leer)."
			} else {
				en.IPv6IID = iid.String()
			}
		default:
			errs["ipv6_mode"] = "Erlaubt: host, prefix."
		}
	}
	if providerID != "" {
		src := in.Options
		if src == nil && !create {
			src = en.Options
		}
		opts, oerrs := provider.ValidateOptions(info, normalizeNumbers(src))
		for k, v := range oerrs {
			errs[k] = v
		}
		en.Options = opts
		if info.MaxEntries > 0 {
			entries, err := a.d.Store.Entries(store.EntryFilter{AccountID: en.AccountID})
			if err != nil {
				return "", nil, err
			}
			others := 0
			for _, o := range entries {
				if o.ID != en.ID {
					others++
				}
			}
			if others >= info.MaxEntries {
				errs["account_id"] = fmt.Sprintf("Mit einem %s-Konto ist nur ein Eintrag möglich. Bitte ein eigenes Konto anlegen.", info.Name)
			}
		}
	}
	return providerID, errs, nil
}

// normalizeNumbers turns int values into float64 like decoded JSON (stored options come back as float64 already).
func normalizeNumbers(m map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		if i, ok := v.(int); ok {
			out[k] = float64(i)
		} else {
			out[k] = v
		}
	}
	return out
}

// resetRuntime prepares an entry for a fresh attempt after create or edit.
func resetRuntime(en *store.Entry) {
	en.State, en.BlockReason, en.LastError, en.FailCount, en.NextAttemptAt = "pending", "", "", 0, 0
	en.ForceUpdate, en.FailedNotified, en.FailedSince = true, false, 0
	if !en.Enabled {
		en.State, en.ForceUpdate = "disabled", false
	}
}

func (a *API) handleEntryCreate(w http.ResponseWriter, r *http.Request) {
	var in entryIn
	if !decode(w, r, &in) {
		return
	}
	en := &store.Entry{Enabled: true, Options: map[string]any{}}
	providerID, errs, err := a.applyEntry(en, in, true)
	if err != nil {
		internalError(w, err)
		return
	}
	if len(errs) > 0 {
		writeFields(w, errs)
		return
	}
	resetRuntime(en)
	if err := a.d.Store.CreateEntry(en, a.nowMS()); err != nil {
		internalError(w, err)
		return
	}
	a.d.Engine.Trigger()
	writeJSON(w, http.StatusCreated, a.entryJSON(en, providerID))
}

func (a *API) handleEntryUpdate(w http.ResponseWriter, r *http.Request) {
	en, ok := a.loadEntry(w, r)
	if !ok {
		return
	}
	var in entryIn
	if !decode(w, r, &in) {
		return
	}
	providerID, errs, err := a.applyEntry(en, in, false)
	if err != nil {
		internalError(w, err)
		return
	}
	if len(errs) > 0 {
		writeFields(w, errs)
		return
	}
	resetRuntime(en)
	en.ProviderState = map[string]string{} // zone ids etc. may no longer fit
	en.UpdatedAt = bump(en.UpdatedAt, a.nowMS())
	if err := a.d.Store.SaveEntry(en); err != nil {
		internalError(w, err)
		return
	}
	a.d.Engine.Trigger()
	writeJSON(w, http.StatusOK, a.entryJSON(en, providerID))
}

func (a *API) handleEntryDelete(w http.ResponseWriter, r *http.Request) {
	en, ok := a.loadEntry(w, r)
	if !ok {
		return
	}
	if err := a.d.Store.DeleteEntry(en.ID); err != nil {
		internalError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) handleEntryForce(w http.ResponseWriter, r *http.Request) {
	en, ok := a.loadEntry(w, r)
	if !ok {
		return
	}
	acc, err := a.d.Store.Account(en.AccountID)
	if err != nil {
		internalError(w, err)
		return
	}
	switch {
	case !en.Enabled:
		writeError(w, http.StatusConflict, "Der Eintrag ist deaktiviert.")
		return
	case en.State == "blocked" || acc.State == "auth_failed":
		writeError(w, http.StatusConflict, "Der Eintrag ist angehalten. Bitte „Erneut versuchen“ verwenden oder die Zugangsdaten ändern.")
		return
	case en.LastAttemptAt > 0 && a.nowMS()-en.LastAttemptAt < 60_000:
		writeError(w, http.StatusConflict, "Der letzte Versuch war vor weniger als einer Minute. Bitte kurz warten.")
		return
	}
	en.ForceUpdate, en.NextAttemptAt = true, 0
	en.UpdatedAt = bump(en.UpdatedAt, a.nowMS())
	if err := a.d.Store.SaveEntry(en); err != nil {
		internalError(w, err)
		return
	}
	a.d.Engine.Trigger()
	writeJSON(w, http.StatusAccepted, map[string]bool{"queued": true})
}

func (a *API) handleEntryReset(w http.ResponseWriter, r *http.Request) {
	en, ok := a.loadEntry(w, r)
	if !ok {
		return
	}
	resetRuntime(en)
	en.UpdatedAt = bump(en.UpdatedAt, a.nowMS())
	if err := a.d.Store.SaveEntry(en); err != nil {
		internalError(w, err)
		return
	}
	a.d.Engine.Trigger()
	writeJSON(w, http.StatusOK, a.entryJSON(en, a.providerOf(en.AccountID)))
}

// ---------------------------------------------------------------- status and dashboard

type warning struct {
	Level   string `json:"level"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

type familyOut struct {
	Address   string                  `json:"address"`
	Prefix    *string                 `json:"prefix,omitempty"`
	Source    string                  `json:"source"`
	Since     int64                   `json:"since"`
	CheckedAt int64                   `json:"checked_at"`
	State     string                  `json:"state"`
	Error     string                  `json:"error"`
	Sources   []ipdetect.SourceResult `json:"sources,omitempty"`
}

func famJSON(f engine.FamilyState, v6, withSources bool) familyOut {
	state := f.State
	if state == "" {
		state = "off"
	}
	addr := f.Address
	if state == "cgnat" {
		addr = ""
	}
	out := familyOut{Address: addr, Source: f.Source, Since: f.Since, CheckedAt: f.CheckedAt, State: state, Error: f.Error}
	if v6 {
		p := f.Prefix
		out.Prefix = &p
	}
	if withSources {
		out.Sources = f.Sources
		if out.Sources == nil {
			out.Sources = []ipdetect.SourceResult{}
		}
	}
	return out
}

type overview struct {
	accounts []*store.Account
	entries  []*store.Entry
	status   engine.Status
	warnings []warning
	counts   map[string]int
}

func (a *API) overview() (*overview, error) {
	accts, err := a.d.Store.Accounts()
	if err != nil {
		return nil, err
	}
	entries, err := a.d.Store.Entries(store.EntryFilter{})
	if err != nil {
		return nil, err
	}
	o := &overview{accounts: accts, entries: entries, status: a.d.Engine.Status(),
		counts: map[string]int{"total": len(entries), "ok": 0, "pending": 0, "retrying": 0, "blocked": 0, "disabled": 0}}
	ip := o.status.IP
	need6 := false
	for _, en := range entries {
		o.counts[en.State]++
		need6 = need6 || (en.Enabled && en.IPVersion != "ipv4")
	}
	if ip.IPv4.State == "cgnat" {
		o.warnings = append(o.warnings, warning{"warning", "cgnat", ip.IPv4.Error})
	}
	for _, f := range []struct {
		name string
		st   engine.FamilyState
	}{{"IPv4", ip.IPv4}, {"IPv6", ip.IPv6}} {
		if f.st.State == "failed" {
			o.warnings = append(o.warnings, warning{"warning", "detection_failed", f.st.Error})
		}
		if f.st.Disagree {
			o.warnings = append(o.warnings, warning{"warning", "sources_disagree", f.st.Error})
		}
	}
	if need6 && ip.IPv6.CheckedAt > 0 && ip.IPv6.Address == "" && ip.IPv6.Prefix == "" {
		o.warnings = append(o.warnings, warning{"warning", "no_ipv6", "Keine IPv6-Adresse verfügbar. IPv6-Einträge werden nicht aktualisiert."})
	}
	for _, acc := range accts {
		if acc.State == "auth_failed" {
			o.warnings = append(o.warnings, warning{"critical", "auth_failed",
				fmt.Sprintf("Konto „%s“: %s", acc.Name, acc.StateMessage)})
		}
	}
	held := a.d.Engine.DNSHeld()
	for _, en := range entries {
		switch {
		case held[en.ID] && en.State == "ok" && en.Enabled:
			o.warnings = append(o.warnings, warning{"warning", "dns_differs", fmt.Sprintf("Eintrag „%s“: Im öffentlichen DNS "+
				"steht dauerhaft eine andere Adresse, etwa weil der Anbieter die Anfragen über einen Proxy leitet. Die Adresse "+
				"wird deshalb nicht immer wieder gesendet; ändert sie sich, wird sie wie immer aktualisiert.", en.Hostname)})
		case en.State == "blocked" && en.BlockReason != "badauth":
			o.warnings = append(o.warnings, warning{"critical", "blocked", fmt.Sprintf("Eintrag „%s“: %s", en.Hostname, en.LastError)})
		case en.State == "retrying" && en.FailCount >= 3:
			o.warnings = append(o.warnings, warning{"warning", "retrying", fmt.Sprintf("Eintrag „%s“: %s", en.Hostname, en.LastError)})
		}
	}
	if o.warnings == nil {
		o.warnings = []warning{}
	}
	return o, nil
}

func (a *API) handleStatus(w http.ResponseWriter, _ *http.Request) {
	o, err := a.overview()
	if err != nil {
		internalError(w, err)
		return
	}
	st := o.status
	sched := "running"
	if st.Paused {
		sched = "paused"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version": a.d.Version, "core_mode": a.d.CoreMode, "started_at": st.StartedAt,
		"scheduler": map[string]any{"state": sched, "last_check_at": st.LastCheck, "next_check_at": st.NextCheck},
		"ip":        map[string]any{"ipv4": famJSON(st.IP.IPv4, false, false), "ipv6": famJSON(st.IP.IPv6, true, false)},
		"entries":   o.counts,
		"warnings":  o.warnings,
	})
}

func (a *API) handleDashboard(w http.ResponseWriter, _ *http.Request) {
	o, err := a.overview()
	if err != nil {
		internalError(w, err)
		return
	}
	authFailed := 0
	for _, acc := range o.accounts {
		if acc.State == "auth_failed" {
			authFailed++
		}
	}
	okN, failed, err := a.d.Store.UpdateStats(a.d.Now().Add(-24 * time.Hour).UnixMilli())
	if err != nil {
		internalError(w, err)
		return
	}
	ip := o.status.IP
	v4 := famJSON(ip.IPv4, false, false).Address
	writeJSON(w, http.StatusOK, map[string]any{
		"ipv4": v4, "ipv6": ip.IPv6.Address, "ipv6_prefix": ip.IPv6.Prefix, "last_ip_change_at": ip.LastChangeAt,
		"entries":       map[string]int{"total": o.counts["total"], "ok": o.counts["ok"], "problems": o.counts["blocked"] + o.counts["retrying"]},
		"accounts":      map[string]int{"total": len(o.accounts), "auth_failed": authFailed},
		"updates_24h":   map[string]int{"ok": okN, "failed": failed},
		"last_check_at": o.status.LastCheck, "next_check_at": o.status.NextCheck,
		"warnings": o.warnings,
	})
}

// ---------------------------------------------------------------- IP

func (a *API) handleIP(w http.ResponseWriter, _ *http.Request) {
	ip := a.d.Engine.Status().IP
	writeJSON(w, http.StatusOK, map[string]any{"ipv4": famJSON(ip.IPv4, false, true), "ipv6": famJSON(ip.IPv6, true, true)})
}

func resultJSON(r ipdetect.Result, v6 bool) familyOut {
	state := r.Code
	if state == "" {
		state = "off"
	}
	out := familyOut{Address: r.Address, Source: r.Source, State: state, Sources: r.Sources}
	if out.Sources == nil {
		out.Sources = []ipdetect.SourceResult{}
	}
	if v6 {
		p := r.Prefix
		out.Prefix = &p
	}
	return out
}

func (a *API) handleIPDetect(w http.ResponseWriter, r *http.Request) {
	if !a.limited(w, "detect", 10*time.Second) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	v4, v6 := a.d.Engine.DetectAll(ctx)
	now := a.nowMS()
	o4, o6 := resultJSON(v4, false), resultJSON(v6, true)
	o4.CheckedAt, o6.CheckedAt = now, now
	writeJSON(w, http.StatusOK, map[string]any{"ipv4": o4, "ipv6": o6})
}

type ifAddrOut struct {
	Address   string   `json:"address"`
	PrefixLen int      `json:"prefix_len"`
	Flags     []string `json:"flags"`
	Usable    bool     `json:"usable"`
}

func (a *API) handleInterfaces(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"default_ipv6_interface": netx.DefaultRouteV6Interface(a.d.Detector.RoutePath)}
	addrs, _ := netx.ReadIfInet6(a.d.Detector.IfInet6Path)
	byIface := map[string][]ifAddrOut{}
	var names []string
	if ifs, err := net.Interfaces(); err == nil {
		for _, i := range ifs {
			if i.Flags&net.FlagLoopback == 0 {
				byIface[i.Name] = []ifAddrOut{}
				names = append(names, i.Name)
			}
		}
	}
	for _, ad := range addrs {
		if ad.Addr.IsLoopback() || ad.Addr.IsLinkLocalUnicast() {
			continue
		}
		if _, ok := byIface[ad.Interface]; !ok {
			names = append(names, ad.Interface)
		}
		byIface[ad.Interface] = append(byIface[ad.Interface], ifAddrOut{Address: ad.Addr.String(), PrefixLen: ad.PrefixLen,
			Flags: ad.Flags, Usable: ad.Usable})
	}
	sort.Strings(names)
	list := []map[string]any{}
	for _, n := range slices.Compact(names) {
		list = append(list, map[string]any{"name": n, "ipv6": byIface[n]})
	}
	out["interfaces"] = list
	out["preview"] = ""
	if iid := r.URL.Query().Get("iid"); iid != "" {
		id, err := netx.ParseIID(iid)
		if err != nil {
			writeFields(w, map[string]string{"iid": "Ungültige Interface-ID."})
			return
		}
		if p, err := netip.ParsePrefix(a.d.Engine.Status().IP.IPv6.Prefix); err == nil {
			if addr, err := netx.Combine(p, id); err == nil {
				out["preview"] = addr.String()
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// ---------------------------------------------------------------- history

func (a *API) handleHistory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.HistoryFilter{Limit: 50, Kind: q.Get("kind"), Result: q.Get("result")}
	errs := map[string]string{}
	num := func(key string, dst *int64) {
		if v := q.Get(key); v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 {
				errs[key] = "Ungültige Zahl."
				return
			}
			*dst = n
		}
	}
	var limit int64 = 50
	num("limit", &limit)
	num("before", &f.Before)
	num("entry_id", &f.EntryID)
	if limit < 1 || limit > 200 {
		errs["limit"] = "Erlaubt: 1 bis 200."
	}
	if f.Kind != "" && !slices.Contains([]string{"update", "ip_change", "detect_failed"}, f.Kind) {
		errs["kind"] = "Erlaubt: update, ip_change, detect_failed."
	}
	if f.Result != "" && !slices.Contains([]string{"ok", "error", "blocked"}, f.Result) {
		errs["result"] = "Erlaubt: ok, error, blocked."
	}
	if len(errs) > 0 {
		writeFields(w, errs)
		return
	}
	f.Limit = int(limit)
	items, err := a.d.Store.History(f)
	if err != nil {
		internalError(w, err)
		return
	}
	var next int64
	if len(items) == f.Limit {
		next = items[len(items)-1].ID
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "next_before": next})
}

func (a *API) handleHistoryClear(w http.ResponseWriter, _ *http.Request) {
	if err := a.d.Store.ClearHistory(); err != nil {
		internalError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------------------------------------------------------------- settings

func (a *API) settingsJSON(s config.Settings) map[string]any {
	b, _ := json.Marshal(s)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	pw, _ := a.d.Store.GetSecret("fritzbox_password")
	fb := m["fritzbox"].(map[string]any)
	fb["password"] = secretFlag{Set: pw != ""}
	return m
}

func (a *API) handleSettings(w http.ResponseWriter, _ *http.Request) {
	s, err := a.d.Engine.Settings()
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, a.settingsJSON(s))
}

func (a *API) handleSettingsUpdate(w http.ResponseWriter, r *http.Request) {
	var in map[string]json.RawMessage
	if !decode(w, r, &in) {
		return
	}
	cur, err := a.d.Engine.Settings()
	if err != nil {
		internalError(w, err)
		return
	}
	b, _ := json.Marshal(cur)
	var merged map[string]json.RawMessage
	_ = json.Unmarshal(b, &merged)
	errs := map[string]string{}
	var password *string
	passwordGiven := false
	for k, v := range in {
		if _, known := merged[k]; !known {
			errs[k] = "Unbekanntes Feld."
			continue
		}
		if k != "fritzbox" {
			merged[k] = v
			continue
		}
		var fbIn map[string]json.RawMessage
		if json.Unmarshal(v, &fbIn) != nil {
			errs["fritzbox"] = "Objekt erwartet."
			continue
		}
		var fbCur map[string]json.RawMessage
		_ = json.Unmarshal(merged["fritzbox"], &fbCur)
		for fk, fv := range fbIn {
			if fk == "password" {
				s := strings.TrimSpace(string(fv))
				switch {
				case s == "null":
					passwordGiven = true
				case strings.HasPrefix(s, `"`):
					var p string
					_ = json.Unmarshal(fv, &p)
					password, passwordGiven = &p, true
				case strings.HasPrefix(s, "{"): // {"set": …}: unchanged
				default:
					errs["fritzbox.password"] = "Text erwartet."
				}
				continue
			}
			if _, known := fbCur[fk]; !known {
				errs["fritzbox."+fk] = "Unbekanntes Feld."
				continue
			}
			fbCur[fk] = fv
		}
		merged["fritzbox"], _ = json.Marshal(fbCur)
	}
	if len(errs) > 0 {
		writeFields(w, errs)
		return
	}
	var next config.Settings
	for k, v := range merged {
		one, _ := json.Marshal(map[string]json.RawMessage{k: v})
		if err := json.Unmarshal(one, &next); err != nil {
			errs[k] = "Falscher Typ."
		}
	}
	if len(errs) > 0 {
		writeFields(w, errs)
		return
	}
	ifaceExists := func(name string) bool {
		_, err := net.InterfaceByName(name)
		return err == nil
	}
	for k, v := range next.Validate(ifaceExists) {
		errs[k] = v
	}
	if password != nil && len(*password) > 128 {
		errs["fritzbox.password"] = "Zu lang."
	}
	if len(errs) > 0 {
		writeFields(w, errs)
		return
	}
	if err := a.d.Store.SetJSON("settings", next); err != nil {
		internalError(w, err)
		return
	}
	if passwordGiven {
		pw := ""
		if password != nil {
			pw = *password
		}
		if err := a.d.Store.SetSecret("fritzbox_password", pw); err != nil {
			internalError(w, err)
			return
		}
		a.d.Engine.Redactor().Add(pw)
	}
	a.d.Engine.Trigger()
	writeJSON(w, http.StatusOK, a.settingsJSON(next))
}

func (a *API) handleFritzTest(w http.ResponseWriter, r *http.Request) {
	if !a.limited(w, "fritztest", 5*time.Second) {
		return
	}
	s, err := a.d.Engine.Settings()
	if err != nil {
		internalError(w, err)
		return
	}
	fb := a.d.Engine.FritzClient(s)
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	out := map[string]any{"ok": false, "ipv4": "", "ipv6_prefix": "", "message": ""}
	ip, err := fb.ExternalIPv4(ctx)
	if err != nil {
		switch {
		case errors.Is(err, fritzbox.ErrUnauthorized):
			out["message"] = "Die FRITZ!Box hat die Anmeldung abgelehnt. Bitte Benutzername und Passwort prüfen."
		case s.FritzBox.Mode == "igd":
			out["message"] = "Die FRITZ!Box antwortet nicht auf UPnP. Bitte „Statusinformationen über UPnP übertragen“ aktivieren."
		default:
			out["message"] = "Die FRITZ!Box antwortet nicht über TR-064. Bitte Adresse und „Zugriff für Anwendungen zulassen“ prüfen."
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	out["ok"], out["ipv4"] = true, ip.String()
	if p, err := fb.IPv6Prefix(ctx); err == nil {
		out["ipv6_prefix"] = p.String()
	}
	writeJSON(w, http.StatusOK, out)
}
