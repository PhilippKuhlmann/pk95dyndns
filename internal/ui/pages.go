package ui

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"pk95dyndns/internal/provider"
)

// The pages render on the server from the app's own API (u.get); what a page does in the browser
// is web/static/dyndns.js. Titles, texts, columns and order follow PK95 Core's DynDNS module.

// ---------------------------------------------------------------- labels and colours

// label: a state as a word and its colour of PK95 Design (site/bausteine/badges.html):
// green, yellow, red, blue or "" (grey).
type label struct{ Text, Tone string }

var (
	entryStates = map[string]label{
		"ok": {"Aktuell", "green"}, "pending": {"Ausstehend", "blue"}, "retrying": {"Neuer Versuch", "yellow"},
		"blocked": {"Angehalten", "red"}, "disabled": {"Ausgeschaltet", ""},
	}
	accountStates = map[string]label{"ok": {"In Ordnung", "green"}, "auth_failed": {"Anmeldung abgelehnt", "red"}}
	ipStates      = map[string]label{
		"ok": {"Erkannt", "green"}, "unconfirmed": {"Wird bestätigt", "blue"}, "failed": {"Nicht ermittelt", "red"},
		"cgnat": {"CGNAT", "yellow"}, "off": {"Nicht benutzt", ""},
	}
	results = map[string]label{"ok": {"Erfolgreich", "green"}, "error": {"Fehler", "red"}, "blocked": {"Angehalten", "red"}}

	blockReasons = map[string]string{
		"badauth":  "Der Anbieter hat die Zugangsdaten abgelehnt.",
		"nohost":   "Der Anbieter kennt den Namen nicht.",
		"notfqdn":  "Der Name ist kein vollständiger Hostname.",
		"numhost":  "Zu viele Namen in einer Anfrage.",
		"notyours": "Der Name gehört nicht zu diesem Konto.",
		"abuse":    "Der Anbieter hat das Konto wegen zu vieler Anfragen gesperrt.",
		"badagent": "Der Anbieter lehnt das Programm ab.",
		"limit":    "Zu viele Aktualisierungen in 24 Stunden.",
		"config":   "Die Einstellungen passen nicht zum Eintrag.",
	}
	ipVersions = map[string]string{"ipv4": "Nur IPv4", "ipv6": "Nur IPv6", "both": "IPv4 und IPv6"}
	families   = map[string]string{"ipv4": "IPv4", "ipv6": "IPv6", "ipv6_prefix": "IPv6-Präfix", "both": "IPv4 und IPv6"}
	kinds      = map[string]string{"update": "Aktualisierung", "ip_change": "IP-Wechsel", "detect_failed": "Erkennung fehlgeschlagen"}
	triggers   = map[string]string{"change": "IP geändert", "forced": "Regelmäßig", "manual": "Von Hand", "retry": "Neuer Versuch"}

	// where a warning of /api/status is dealt with
	warningPages = map[string][2]string{
		"auth_failed": {"/konten", "Zu den Konten"}, "blocked": {"/eintraege", "Zu den Einträgen"},
		"retrying": {"/eintraege", "Zu den Einträgen"}, "detection_failed": {"/einstellungen", "Zu den Einstellungen"},
		"sources_disagree": {"/einstellungen", "Zu den Einstellungen"}, "no_ipv6": {"/einstellungen", "Zu den Einstellungen"},
		"dns_differs": {"/einstellungen", "Zu den Einstellungen"},
	}

	entryFilters  = []option{{"", "Alle"}, {"ok", "Aktuell"}, {"pending", "Ausstehend"}, {"retrying", "Neuer Versuch"}, {"blocked", "Angehalten"}, {"disabled", "Ausgeschaltet"}}
	kindFilters   = []option{{"", "Alle"}, {"update", "Aktualisierungen"}, {"ip_change", "IP-Wechsel"}, {"detect_failed", "Erkennung fehlgeschlagen"}}
	resultFilters = []option{{"", "Alle Ergebnisse"}, {"ok", "Erfolgreich"}, {"error", "Fehler"}, {"blocked", "Angehalten"}}
	fritzModes    = []option{{"igd", "UPnP (ohne Anmeldung)"}, {"tr064", "TR-064 (mit Anmeldung)"}}
	sourceNames   = map[string]map[string]string{
		"ipv4": {"http": "Webdienste", "fritzbox": "FRITZ!Box"},
		"ipv6": {"interface": "Netzwerkschnittstelle des LXC", "http": "Webdienste", "fritzbox": "FRITZ!Box (nur Präfix)"},
	}
	sourceOrder = map[string][]string{"ipv4": {"http", "fritzbox"}, "ipv6": {"interface", "http", "fritzbox"}}
	ifaceFlags  = map[string]string{"temporary": "temporär", "deprecated": "veraltet", "tentative": "vorläufig", "stable": "stabil"}
)

const historyPage = 50

type option struct{ Value, Label string }

func stateOf(m map[string]label, state string) label {
	if l, ok := m[state]; ok {
		return l
	}
	if state == "" {
		return label{"–", ""}
	}
	return label{state, ""}
}

// sourceLabel: "http:api.ipify.org" → "Webdienst api.ipify.org", "interface:eth0" → "Schnittstelle eth0"
func sourceLabel(id string) string {
	kind, name, _ := strings.Cut(id, ":")
	switch kind {
	case "http":
		return "Webdienst " + name
	case "interface":
		return "Schnittstelle " + name
	case "fritzbox":
		return "FRITZ!Box"
	case "":
		return "–"
	}
	return id
}

// ---------------------------------------------------------------- time

var german = time.FixedZone("", 0)

func init() {
	if loc, err := time.LoadLocation("Europe/Berlin"); err == nil {
		german = loc
	}
}

// when: Unix milliseconds → "14.11.2026, 08:14", "–" for 0.
func when(ms int64) string {
	if ms <= 0 {
		return "–"
	}
	return time.UnixMilli(ms).In(german).Format("02.01.2006, 15:04")
}

// ago: Unix milliseconds → "vor 5 Minuten" / "in 3 Minuten", "–" for 0.
func ago(ms int64, now time.Time) string {
	if ms <= 0 {
		return "–"
	}
	d := time.UnixMilli(ms).Sub(now).Seconds()
	units := []struct {
		secs        float64
		one, plural string
	}{
		{31536000, "Jahr", "Jahren"}, {2592000, "Monat", "Monaten"}, {604800, "Woche", "Wochen"}, {86400, "Tag", "Tagen"},
		{3600, "Stunde", "Stunden"}, {60, "Minute", "Minuten"}, {1, "Sekunde", "Sekunden"},
	}
	for i, u := range units {
		if abs(d) < u.secs && i < len(units)-1 {
			continue
		}
		n := int(abs(d) / u.secs)
		if n == 0 {
			n = 1
		}
		word := u.plural
		if n == 1 {
			word = u.one
		}
		if d < 0 {
			return fmt.Sprintf("vor %d %s", n, word)
		}
		return fmt.Sprintf("in %d %s", n, word)
	}
	return "–"
}

func abs(f float64) float64 {
	if f < 0 {
		return -f
	}
	return f
}

// ---------------------------------------------------------------- what the API answers

type warning struct {
	Level   string `json:"level"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

type family struct {
	Address   string  `json:"address"`
	Prefix    *string `json:"prefix"`
	Source    string  `json:"source"`
	Since     int64   `json:"since"`
	CheckedAt int64   `json:"checked_at"`
	State     string  `json:"state"`
	Error     string  `json:"error"`
}

type status struct {
	Scheduler struct {
		State       string `json:"state"`
		LastCheckAt int64  `json:"last_check_at"`
		NextCheckAt int64  `json:"next_check_at"`
	} `json:"scheduler"`
	IP       map[string]family `json:"ip"`
	Entries  map[string]int    `json:"entries"`
	Warnings []warning         `json:"warnings"`
}

type dashboard struct {
	Accounts   map[string]int `json:"accounts"`
	Updates24h map[string]int `json:"updates_24h"`
}

type historyItem struct {
	ID         int64  `json:"id"`
	At         int64  `json:"at"`
	Kind       string `json:"kind"`
	EntryID    int64  `json:"entry_id"`
	Hostname   string `json:"hostname"`
	Provider   string `json:"provider"`
	Family     string `json:"family"`
	OldIP      string `json:"old_ip"`
	NewIP      string `json:"new_ip"`
	Trigger    string `json:"trigger"`
	Result     string `json:"result"`
	Code       string `json:"code"`
	Message    string `json:"message"`
	DurationMS int64  `json:"duration_ms"`
}

type historyPageAnswer struct {
	Items      []historyItem `json:"items"`
	NextBefore int64         `json:"next_before"`
}

type entry struct {
	ID            int64             `json:"id"`
	Hostname      string            `json:"hostname"`
	AccountID     int64             `json:"account_id"`
	Provider      string            `json:"provider"`
	IPVersion     string            `json:"ip_version"`
	IPv6Mode      string            `json:"ipv6_mode"`
	Enabled       bool              `json:"enabled"`
	State         string            `json:"state"`
	BlockReason   string            `json:"block_reason"`
	Target        map[string]string `json:"target"`
	LastUpdateAt  int64             `json:"last_update_at"`
	NextAttemptAt int64             `json:"next_attempt_at"`
	LastError     string            `json:"last_error"`
}

type account struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	Provider     string `json:"provider"`
	State        string `json:"state"`
	StateMessage string `json:"state_message"`
	Entries      int    `json:"entries"`
}

// ---------------------------------------------------------------- shared views

// warningView: a warning of /api/status as a note on top, with the way to its fix.
type warningView struct {
	Code, Message, Tone, Href, Link string
}

func warningsOf(ws []warning, here string) []warningView {
	var out []warningView
	for _, w := range ws {
		v := warningView{Code: w.Code, Message: w.Message, Tone: "yellow"}
		if v.Message == "" {
			v.Message = w.Code
		}
		if w.Level == "critical" {
			v.Tone = "red"
		}
		if p, ok := warningPages[w.Code]; ok && p[0] != here {
			v.Href, v.Link = p[0], p[1]
		}
		out = append(out, v)
	}
	return out
}

// segment: a choice of a filter (a select that sets one query parameter of the page).
type segment struct {
	Value, Label string
	On           bool
}

func segments(opts []option, active string) []segment {
	out := make([]segment, len(opts))
	for i, o := range opts {
		out[i] = segment{o.Value, o.Label, o.Value == active}
	}
	return out
}

// choice: an <option> of a filter select.
type choice struct {
	Value, Label string
	Selected     bool
}

func validOption(opts []option, v string) bool {
	return slices.ContainsFunc(opts, func(o option) bool { return o.Value == v })
}

func providerNames(ps []provider.Info) map[string]string {
	m := map[string]string{}
	for _, p := range ps {
		m[p.ID] = p.Name
	}
	return m
}

func orDash(s string) string {
	if s == "" {
		return "–"
	}
	return s
}

// ---------------------------------------------------------------- Übersicht

// tile: a key figure on top of the overview (pk-tile); Tone only when the figure is good or bad.
type tile struct {
	Key, Href, Icon, Value, Label, Tone string
}

type familyView struct {
	Key, Title, Address, Prefix, Source, Error string
	State                                      label
	Since                                      int64
}

type recentView struct {
	At                     int64
	Title, Message, Change string
	Result                 label
	ResultCode             string
}

type overviewView struct {
	LoadError   string
	Paused      bool
	LastCheck   int64
	NextCheck   int64
	Warnings    []warningView
	Tiles       []tile
	Families    []familyView
	Recent      []recentView
	RecentError string
}

func (u *UI) overview(r *http.Request) any {
	v := overviewView{}
	var st status
	if v.LoadError = u.get(r, "/api/status", nil, &st); v.LoadError != "" {
		return v
	}
	var db dashboard
	_ = u.get(r, "/api/dashboard", nil, &db)
	v.Paused = st.Scheduler.State == "paused"
	v.LastCheck, v.NextCheck = st.Scheduler.LastCheckAt, st.Scheduler.NextCheckAt
	v.Warnings = warningsOf(st.Warnings, "/")

	c := st.Entries
	problems := c["blocked"] + c["retrying"]
	problemHref, problemTone := "/eintraege", ""
	switch {
	case c["blocked"] > 0:
		problemHref, problemTone = "/eintraege?state=blocked", "red"
	case c["retrying"] > 0:
		problemHref, problemTone = "/eintraege?state=retrying", "yellow"
	}
	var more []string
	if n := c["pending"]; n > 0 {
		more = append(more, fmt.Sprintf("%d ausstehend", n))
	}
	if n := c["disabled"]; n > 0 {
		more = append(more, fmt.Sprintf("%d ausgeschaltet", n))
	}
	entriesLabel := "Einträge"
	if len(more) > 0 {
		entriesLabel += ", davon " + strings.Join(more, ", ")
	}
	okTone := ""
	if c["total"] > 0 && c["ok"] == c["total"]-c["disabled"] {
		okTone = "green"
	}
	accountsTone, accountsLabel := "", "Konten"
	if n := db.Accounts["auth_failed"]; n > 0 {
		accountsTone, accountsLabel = "red", fmt.Sprintf("Konten, %d abgelehnt", n)
	}
	updatesTone, updatesLabel := "", "Aktualisierungen in 24 Stunden"
	if n := db.Updates24h["failed"]; n > 0 {
		updatesTone, updatesLabel = "yellow", fmt.Sprintf("Aktualisierungen in 24 Stunden, %d fehlgeschlagen", n)
	}
	v.Tiles = []tile{
		{"entries", "/eintraege", "list", strconv.Itoa(c["total"]), entriesLabel, ""},
		{"ok", "/eintraege?state=ok", "check", strconv.Itoa(c["ok"]), "Aktuell", okTone},
		{"problems", problemHref, "warn", strconv.Itoa(problems), "Probleme", problemTone},
		{"accounts", "/konten", "key", strconv.Itoa(db.Accounts["total"]), accountsLabel, accountsTone},
		{"updates", "/verlauf?art=update", "refresh", strconv.Itoa(db.Updates24h["ok"]), updatesLabel, updatesTone},
	}

	for _, f := range []struct{ key, title string }{{"ipv4", "Öffentliche IPv4"}, {"ipv6", "IPv6"}} {
		ip := st.IP[f.key]
		fv := familyView{Key: f.key, Title: f.title, Address: ip.Address, Since: ip.Since, Error: ip.Error,
			State: stateOf(ipStates, orState(ip.State))}
		if ip.Prefix != nil {
			fv.Prefix = *ip.Prefix
		}
		if ip.Source != "" {
			fv.Source = sourceLabel(ip.Source)
		}
		v.Families = append(v.Families, fv)
	}

	var h historyPageAnswer
	if v.RecentError = u.get(r, "/api/history", url.Values{"limit": {"8"}}, &h); v.RecentError == "" {
		for _, it := range h.Items {
			v.Recent = append(v.Recent, recentView{At: it.At, Title: recentTitle(it), Message: it.Message,
				Change: change(it), Result: stateOf(results, it.Result), ResultCode: it.Result})
		}
	}
	return v
}

func orState(s string) string {
	if s == "" {
		return "off"
	}
	return s
}

func recentTitle(it historyItem) string {
	if it.Hostname != "" {
		return it.Hostname
	}
	return kinds[it.Kind]
}

// change: "198.51.100.122 → 198.51.100.24", only the new address without an old one
func change(it historyItem) string {
	switch {
	case it.NewIP == "":
		return it.OldIP
	case it.OldIP == "":
		return it.NewIP
	}
	return it.OldIP + " → " + it.NewIP
}

// ---------------------------------------------------------------- Einträge

type entryRow struct {
	ID                                             int64
	Hostname, Account, Version, BlockReason, Error string
	Targets                                        []string
	State                                          label
	StateCode                                      string
	LastUpdate, NextAttempt                        int64
	Blocked, Disabled                              bool
}

type entriesView struct {
	LoadError  string
	NoAccounts bool
	State      []segment
	Accounts   []choice
	Filtered   bool
	Rows       []entryRow
	Total      int
	Providers  []provider.Info
	Dialog     []dialogAccount // the accounts for the entry dialog
}

// dialogAccount: what the entry dialog needs of an account (no secrets).
type dialogAccount struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Provider string `json:"provider"`
	Entries  int    `json:"entries"`
}

func (u *UI) entries(r *http.Request) any {
	v := entriesView{}
	q := r.URL.Query()
	state := q.Get("state")
	if !validOption(entryFilters, state) {
		state = ""
	}
	acc := q.Get("konto")
	var accounts []account
	if v.LoadError = u.get(r, "/api/accounts", nil, &accounts); v.LoadError != "" {
		return v
	}
	if v.LoadError = u.get(r, "/api/providers", nil, &v.Providers); v.LoadError != "" {
		return v
	}
	names := providerNames(v.Providers)
	accName := map[int64]string{}
	found := false
	for _, a := range accounts {
		accName[a.ID] = a.Name
		v.Dialog = append(v.Dialog, dialogAccount{a.ID, a.Name, a.Provider, a.Entries})
		id := strconv.FormatInt(a.ID, 10)
		found = found || id == acc
		v.Accounts = append(v.Accounts, choice{id, a.Name, id == acc})
	}
	if !found {
		acc = ""
	}
	v.NoAccounts = len(accounts) == 0
	v.State = segments(entryFilters, state)
	v.Filtered = state != "" || acc != ""
	query := url.Values{}
	if state != "" {
		query.Set("state", state)
	}
	if acc != "" {
		query.Set("account_id", acc)
	}
	var list []entry
	if v.LoadError = u.get(r, "/api/entries", query, &list); v.LoadError != "" {
		return v
	}
	for _, e := range list {
		row := entryRow{ID: e.ID, Hostname: e.Hostname, Account: accName[e.AccountID], StateCode: e.State,
			State: stateOf(entryStates, e.State), LastUpdate: e.LastUpdateAt, Blocked: e.State == "blocked",
			Disabled: e.State == "disabled", Version: ipVersions[e.IPVersion]}
		if row.Account == "" {
			row.Account = names[e.Provider]
		}
		if e.IPv6Mode == "prefix" && e.IPVersion != "ipv4" {
			row.Version += ", Präfix + Interface-ID"
		}
		for _, k := range []string{"ipv4", "ipv6"} {
			if t := e.Target[k]; t != "" {
				row.Targets = append(row.Targets, t)
			}
		}
		if e.State == "blocked" && e.BlockReason != "" {
			row.BlockReason = blockReasons[e.BlockReason]
			if row.BlockReason == "" {
				row.BlockReason = e.BlockReason
			}
		}
		if e.State == "retrying" || e.State == "blocked" {
			row.Error = e.LastError
		}
		if e.State == "retrying" {
			row.NextAttempt = e.NextAttemptAt
		}
		v.Rows = append(v.Rows, row)
	}
	v.Total = len(v.Rows)
	return v
}

// ---------------------------------------------------------------- Konten

type accountRow struct {
	ID                      int64
	Name, Provider, Message string
	Entries                 int
	State                   label
	StateCode               string
	CanTest                 bool
}

type accountsView struct {
	LoadError string
	Rows      []accountRow
	Providers []provider.Info
}

func (u *UI) accounts(r *http.Request) any {
	v := accountsView{}
	if v.LoadError = u.get(r, "/api/providers", nil, &v.Providers); v.LoadError != "" {
		return v
	}
	infos := map[string]provider.Info{}
	for _, p := range v.Providers {
		infos[p.ID] = p
	}
	var list []account
	if v.LoadError = u.get(r, "/api/accounts", nil, &list); v.LoadError != "" {
		return v
	}
	for _, a := range list {
		name := infos[a.Provider].Name
		if name == "" {
			name = a.Provider
		}
		v.Rows = append(v.Rows, accountRow{ID: a.ID, Name: a.Name, Provider: name, Message: a.StateMessage, Entries: a.Entries,
			State: stateOf(accountStates, a.State), StateCode: a.State, CanTest: infos[a.Provider].CanTest})
	}
	return v
}

// ---------------------------------------------------------------- Verlauf

type historyRow struct {
	At                                     int64
	Kind, KindLabel, Hostname, Meta        string
	OldIP, NewIP, Code, Message, ResultKey string
	Result                                 label
}

type historyView struct {
	LoadError string
	Kind      []segment
	Results   []choice
	Entries   []choice
	Filtered  bool
	Rows      []historyRow
	Before    int64  // this page starts below this id (0: the newest)
	Older     string // the address of the next older page, "" at the end
	Query     string // the current filters as a query, for "Neueste"
}

func (u *UI) history(r *http.Request) any {
	v := historyView{}
	q := r.URL.Query()
	kind, result, eid := q.Get("art"), q.Get("ergebnis"), q.Get("eintrag")
	if !validOption(kindFilters, kind) {
		kind = ""
	}
	if !validOption(resultFilters, result) {
		result = ""
	}
	if n, err := strconv.ParseInt(eid, 10, 64); err != nil || n <= 0 {
		eid = ""
	}
	before, _ := strconv.ParseInt(q.Get("vor"), 10, 64)
	before = max(before, 0)

	var ps []provider.Info
	_ = u.get(r, "/api/providers", nil, &ps)
	names := providerNames(ps)
	var list []entry
	_ = u.get(r, "/api/entries", nil, &list)
	for _, e := range list {
		id := strconv.FormatInt(e.ID, 10)
		v.Entries = append(v.Entries, choice{id, e.Hostname, id == eid})
	}
	for _, o := range resultFilters {
		v.Results = append(v.Results, choice{o.Value, o.Label, o.Value == result})
	}
	v.Kind = segments(kindFilters, kind)
	v.Filtered = kind != "" || result != "" || eid != ""

	filters := url.Values{}
	api := url.Values{"limit": {strconv.Itoa(historyPage)}}
	if kind != "" {
		filters.Set("art", kind)
		api.Set("kind", kind)
	}
	if result != "" {
		filters.Set("ergebnis", result)
		api.Set("result", result)
	}
	if eid != "" {
		filters.Set("eintrag", eid)
		api.Set("entry_id", eid)
	}
	if before > 0 {
		api.Set("before", strconv.FormatInt(before, 10))
	}
	v.Query, v.Before = filters.Encode(), before
	var h historyPageAnswer
	if v.LoadError = u.get(r, "/api/history", api, &h); v.LoadError != "" {
		return v
	}
	for _, it := range h.Items {
		meta := orDash(families[it.Family])
		if it.Family == "" {
			meta = ""
		}
		if it.Provider != "" {
			name := names[it.Provider]
			if name == "" {
				name = it.Provider
			}
			meta = strings.TrimPrefix(meta+" · "+name, " · ")
		}
		if it.Trigger != "" {
			t := triggers[it.Trigger]
			if t == "" {
				t = it.Trigger
			}
			meta = strings.TrimPrefix(meta+" · "+t, " · ")
		}
		kl := kinds[it.Kind]
		if kl == "" {
			kl = it.Kind
		}
		v.Rows = append(v.Rows, historyRow{At: it.At, Kind: it.Kind, KindLabel: kl, Hostname: it.Hostname, Meta: meta,
			OldIP: it.OldIP, NewIP: it.NewIP, Code: it.Code, Message: it.Message, ResultKey: it.Result,
			Result: stateOf(results, it.Result)})
	}
	if h.NextBefore > 0 {
		older := url.Values{}
		for k, vs := range filters {
			older[k] = vs
		}
		older.Set("vor", strconv.FormatInt(h.NextBefore, 10))
		v.Older = "/verlauf?" + older.Encode()
	}
	return v
}

// ---------------------------------------------------------------- Einstellungen

type settingsAnswer struct {
	CheckIntervalMinutes int      `json:"check_interval_minutes"`
	ForceUpdateDays      int      `json:"force_update_days"`
	MaxUpdatesPerDay     int      `json:"max_updates_per_day"`
	DNSVerify            bool     `json:"dns_verify"`
	HistoryDays          int      `json:"history_days"`
	IPv4Sources          []string `json:"ipv4_sources"`
	IPv4Services         []string `json:"ipv4_services"`
	IPv6Sources          []string `json:"ipv6_sources"`
	IPv6Services         []string `json:"ipv6_services"`
	IPv6Interface        string   `json:"ipv6_interface"`
	FritzBox             struct {
		URL      string `json:"url"`
		Mode     string `json:"mode"`
		Username string `json:"username"`
		Password struct {
			Set bool `json:"set"`
		} `json:"password"`
	} `json:"fritzbox"`
}

type interfacesAnswer struct {
	Default    string `json:"default_ipv6_interface"`
	Interfaces []struct {
		Name string `json:"name"`
		IPv6 []struct {
			Address   string   `json:"address"`
			PrefixLen int      `json:"prefix_len"`
			Flags     []string `json:"flags"`
			Usable    bool     `json:"usable"`
		} `json:"ipv6"`
	} `json:"interfaces"`
}

// sourceRow: one source of a family, the switched-on ones first in their order.
type sourceRow struct {
	ID, Label string
	Pos       int // 0-based position among the active ones, -1: off
	Count     int // number of active sources
}

type familySettings struct {
	Key, Title, Intro string
	Sources           []sourceRow
	Services          string
}

type ifaceView struct {
	Name, Label string
	Selected    bool
	Addresses   []string // "2001:db8::1/64 (nicht genutzt: veraltet)"
}

type settingsView struct {
	LoadError    string
	S            settingsAnswer
	Families     []familySettings
	FritzModes   []choice
	Interfaces   []ifaceView
	IfaceAuto    string // label of the empty choice
	IfaceDefault string // the interface of the IPv6 default route
	IfaceLoaded  bool
}

func (u *UI) settings(r *http.Request) any {
	v := settingsView{}
	if v.LoadError = u.get(r, "/api/settings", nil, &v.S); v.LoadError != "" {
		return v
	}
	if v.S.FritzBox.Mode == "" {
		v.S.FritzBox.Mode = "igd"
	}
	for _, m := range fritzModes {
		v.FritzModes = append(v.FritzModes, choice{m.Value, m.Label, m.Value == v.S.FritzBox.Mode})
	}
	v.Families = []familySettings{
		{"ipv4", "IPv4", "Woher die öffentliche IPv4-Adresse kommt. Gefragt wird der Reihe nach; eine neue Adresse von einem Webdienst muss eine zweite Quelle bestätigen.",
			sourceRows("ipv4", v.S.IPv4Sources), strings.Join(v.S.IPv4Services, "\n")},
		{"ipv6", "IPv6", "Woher die IPv6-Adresse und das Präfix kommen. Ohne Quelle gibt es kein IPv6. Die Schnittstelle zuerst, weil Webdienste bei Privacy Extensions eine wechselnde Adresse sehen.",
			sourceRows("ipv6", v.S.IPv6Sources), strings.Join(v.S.IPv6Services, "\n")},
	}
	var ifs interfacesAnswer
	if u.get(r, "/api/interfaces", nil, &ifs) == "" {
		v.IfaceLoaded = true
	}
	v.IfaceAuto, v.IfaceDefault = "Automatisch", ifs.Default
	if ifs.Default != "" {
		v.IfaceAuto += " (Standardroute: " + ifs.Default + ")"
	}
	known := false
	for _, i := range ifs.Interfaces {
		iv := ifaceView{Name: i.Name, Label: i.Name, Selected: i.Name == v.S.IPv6Interface}
		known = known || iv.Selected
		for _, a := range i.IPv6 {
			s := fmt.Sprintf("%s/%d", a.Address, a.PrefixLen)
			if !a.Usable {
				var fl []string
				for _, f := range a.Flags {
					if l := ifaceFlags[f]; l != "" {
						fl = append(fl, l)
					} else {
						fl = append(fl, f)
					}
				}
				note := "nicht genutzt"
				if len(fl) > 0 {
					note += ": " + strings.Join(fl, ", ")
				}
				s += " (" + note + ")"
			}
			iv.Addresses = append(iv.Addresses, s)
		}
		v.Interfaces = append(v.Interfaces, iv)
	}
	if v.S.IPv6Interface != "" && !known {
		v.Interfaces = append(v.Interfaces, ifaceView{Name: v.S.IPv6Interface, Label: v.S.IPv6Interface + " (nicht gefunden)", Selected: true})
	}
	return v
}

func sourceRows(fam string, active []string) []sourceRow {
	var out []sourceRow
	all := sourceOrder[fam]
	for i, id := range active {
		if l, ok := sourceNames[fam][id]; ok {
			out = append(out, sourceRow{ID: id, Label: l, Pos: i, Count: len(active)})
		}
	}
	for _, id := range all {
		if !slices.Contains(active, id) {
			out = append(out, sourceRow{ID: id, Label: sourceNames[fam][id], Pos: -1, Count: len(active)})
		}
	}
	return out
}
