// Package engine runs the checks: it detects the addresses, decides which entries need an
// update, calls the providers and keeps the per-entry state machine (docs/design.md §5).
package engine

import (
	"context"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"pk95dyndns/internal/config"
	"pk95dyndns/internal/events"
	"pk95dyndns/internal/fritzbox"
	"pk95dyndns/internal/ipdetect"
	"pk95dyndns/internal/netx"
	"pk95dyndns/internal/provider"
	"pk95dyndns/internal/secrets"
	"pk95dyndns/internal/store"
)

// Tunables.
const (
	failEventAfter    = 3                // transient failures before dyndns.update.failed
	detectEventAfter  = 3                // failed detections before dyndns.ip.detection_failed
	maxRetryAfter     = 6 * time.Hour    // cap for Retry-After
	abusePause        = 24 * time.Hour   // no requests to an account after "abuse"
	accountSpacing    = 2 * time.Second  // between two requests of one account
	parallelAccounts  = 4                //
	updateTimeout     = 60 * time.Second // per provider update
	backupResumeAfter = 10 * time.Minute
	maxHistoryRows    = 20000
	dnsMismatchChecks = 3
	dnsMaxRepeats     = 2 // repeats of the same address the public DNS never confirms
)

// backoff is the wait after the n-th transient failure in a row.
var backoff = []time.Duration{time.Minute, 2 * time.Minute, 5 * time.Minute, 10 * time.Minute, 30 * time.Minute, time.Hour}

func backoffFor(n int) time.Duration {
	if n < 1 {
		n = 1
	}
	if n > len(backoff) {
		return backoff[len(backoff)-1]
	}
	return backoff[n-1]
}

// FamilyState is the detection state of one family (persisted in kv "ip_state").
type FamilyState struct {
	Address       string                  `json:"address"`
	Prefix        string                  `json:"prefix,omitempty"`
	Source        string                  `json:"source"`
	PrefixSource  string                  `json:"prefix_source,omitempty"`
	Since         int64                   `json:"since"`
	CheckedAt     int64                   `json:"checked_at"`
	State         string                  `json:"state"` // ok | unconfirmed | failed | cgnat | off | ""
	Error         string                  `json:"error"`
	Pending       string                  `json:"pending,omitempty"`
	FailCount     int                     `json:"fail_count"`
	FailNotified  bool                    `json:"fail_notified"`
	CGNATNotified string                  `json:"cgnat_notified,omitempty"`
	Disagree      bool                    `json:"disagree,omitempty"`
	Sources       []ipdetect.SourceResult `json:"sources"`
}

// IPState holds both families.
type IPState struct {
	IPv4          FamilyState `json:"ipv4"`
	IPv6          FamilyState `json:"ipv6"`
	LastChangeAt  int64       `json:"last_change_at"`
	LastHistoryAt int64       `json:"-"`
}

// Status is the engine's view for the API.
type Status struct {
	IP        IPState
	StartedAt int64
	LastCheck int64
	NextCheck int64
	Paused    bool
}

// Engine runs checks and updates.
type Engine struct {
	st        *store.Store
	providers map[string]provider.Provider
	client    *provider.Client
	det       *ipdetect.Detector
	ev        events.Emitter
	red       *secrets.Redactor
	now       func() time.Time
	sleep     func(context.Context, time.Duration)
	resolver  func(ctx context.Context, network, host string) ([]netip.Addr, error)
	fritzHTTP *http.Client

	// AccountSpacing is the pause between two requests of one account (tests set 0).
	AccountSpacing time.Duration

	runMu sync.Mutex // one check at a time

	mu          sync.RWMutex
	ip          IPState
	startedAt   int64
	lastCheck   int64
	nextCheck   int64
	pausedUntil time.Time
	dnsMismatch map[int64]int
	dnsRepeats  map[int64]dnsRepeat   // persisted as "dns_repeats"
	unsaved     map[int64]store.Entry // results the database did not take: used until a save works
	lastPrune   time.Time

	wake chan struct{}
}

// Options configures New.
type Options struct {
	Store     *store.Store
	Providers []provider.Provider
	Client    *provider.Client
	Detector  *ipdetect.Detector
	Events    events.Emitter
	Redactor  *secrets.Redactor
	Now       func() time.Time
	Sleep     func(context.Context, time.Duration)
	Resolver  func(ctx context.Context, network, host string) ([]netip.Addr, error)
	FritzHTTP *http.Client // the FRITZ!Box client's HTTP (demo mode); nil = its own
}

// New creates an engine and loads the persisted IP state and the account secrets into the redactor.
func New(o Options) (*Engine, error) {
	e := &Engine{
		st: o.Store, providers: provider.ByID(o.Providers), client: o.Client, det: o.Detector, ev: o.Events,
		red: o.Redactor, now: o.Now, sleep: o.Sleep, resolver: o.Resolver, fritzHTTP: o.FritzHTTP,
		AccountSpacing: accountSpacing, dnsMismatch: map[int64]int{}, dnsRepeats: map[int64]dnsRepeat{}, unsaved: map[int64]store.Entry{}, wake: make(chan struct{}, 1),
	}
	if e.now == nil {
		e.now = time.Now
	}
	if e.sleep == nil {
		e.sleep = func(ctx context.Context, d time.Duration) {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
			case <-t.C:
			}
		}
	}
	if e.resolver == nil {
		e.resolver = publicResolver
	}
	if e.ev == nil {
		e.ev = events.Log{}
	}
	if e.red == nil {
		e.red = secrets.NewRedactor()
	}
	e.startedAt = e.now().UnixMilli()
	if _, err := e.st.GetJSON("ip_state", &e.ip); err != nil {
		return nil, err
	}
	accts, err := e.st.Accounts()
	if err != nil {
		return nil, err
	}
	for _, a := range accts {
		e.RegisterSecrets(a)
	}
	if pw, err := e.st.GetSecret("fritzbox_password"); err == nil {
		e.red.Add(pw)
	}
	if _, err := e.st.GetJSON("dns_repeats", &e.dnsRepeats); err != nil {
		return nil, err
	}
	e.releaseRepeatBlocks()
	return e, nil
}

// Redactor returns the redactor of known secrets.
func (e *Engine) Redactor() *secrets.Redactor { return e.red }

// RegisterSecrets makes the account's secrets known to the redactor.
func (e *Engine) RegisterSecrets(a *store.Account) {
	for k, v := range a.Secrets {
		if k == "password" || k == "token" || k == "key" {
			e.red.AddBasicAuth(a.Config["username"], v)
		}
		e.red.Add(v)
	}
}

// Settings returns the stored settings with defaults filled in.
func (e *Engine) Settings() (config.Settings, error) {
	s := config.Defaults()
	if _, err := e.st.GetJSON("settings", &s); err != nil {
		return config.Defaults(), err
	}
	s.Normalize()
	return s, nil
}

// Providers returns the provider map.
func (e *Engine) Providers() map[string]provider.Provider { return e.providers }

// Client returns the provider HTTP client.
func (e *Engine) Client() *provider.Client { return e.client }

// Status returns a snapshot.
func (e *Engine) Status() Status {
	e.mu.RLock()
	defer e.mu.RUnlock()
	ip := e.ip
	ip.IPv4.Sources = slices.Clone(ip.IPv4.Sources)
	ip.IPv6.Sources = slices.Clone(ip.IPv6.Sources)
	return Status{IP: ip, StartedAt: e.startedAt, LastCheck: e.lastCheck, NextCheck: e.nextCheck,
		Paused: e.now().Before(e.pausedUntil)}
}

// Trigger asks the run loop for an extra pass (after edits or a manual update).
func (e *Engine) Trigger() {
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

// Pause stops checks until Resume or for at most 10 minutes (backup), and waits for a
// running check to finish.
func (e *Engine) Pause() {
	e.mu.Lock()
	e.pausedUntil = e.now().Add(backupResumeAfter)
	e.mu.Unlock()
	e.runMu.Lock()
	defer e.runMu.Unlock()
}

// Resume ends a pause.
func (e *Engine) Resume() {
	e.mu.Lock()
	e.pausedUntil = time.Time{}
	e.mu.Unlock()
}

func (e *Engine) paused() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.now().Before(e.pausedUntil)
}

// Run checks every interval (with jitter) and on Trigger until ctx is done.
func (e *Engine) Run(ctx context.Context) {
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	e.setNext(5 * time.Second)
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			e.Check(ctx, true)
			d := e.interval()
			e.setNext(d)
			timer.Reset(d)
		case <-e.wake:
			e.mu.RLock()
			never := e.ip.IPv4.CheckedAt == 0 && e.ip.IPv6.CheckedAt == 0
			e.mu.RUnlock()
			e.Check(ctx, never)
		}
	}
}

func (e *Engine) setNext(d time.Duration) {
	e.mu.Lock()
	e.nextCheck = e.now().Add(d).UnixMilli()
	e.mu.Unlock()
}

func (e *Engine) interval() time.Duration {
	s, _ := e.Settings()
	base := time.Duration(s.CheckIntervalMinutes) * time.Minute
	return base + time.Duration(rand.Int64N(int64(base/10)+1))
}

// FritzClient returns a FRITZ!Box client from the settings (password from the store).
func (e *Engine) FritzClient(s config.Settings) *fritzbox.Client {
	pw, _ := e.st.GetSecret("fritzbox_password")
	c := fritzbox.New(s.FritzBox.URL, s.FritzBox.Mode, s.FritzBox.Username, pw)
	if e.fritzHTTP != nil {
		c.HTTP = e.fritzHTTP
	}
	return c
}

func (e *Engine) detectConfigs(s config.Settings) (v4, v6 ipdetect.Config) {
	var fb *fritzbox.Client
	if slices.Contains(s.IPv4Sources, "fritzbox") || slices.Contains(s.IPv6Sources, "fritzbox") {
		fb = e.FritzClient(s)
	}
	v4 = ipdetect.Config{Sources: s.IPv4Sources, Services: s.IPv4Services, Fritz: fb}
	v6 = ipdetect.Config{Sources: s.IPv6Sources, Services: s.IPv6Services, Interface: s.IPv6Interface, Fritz: fb}
	return
}

// DetectAll asks every configured source of both families without changing any state (diagnosis).
func (e *Engine) DetectAll(ctx context.Context) (v4, v6 ipdetect.Result) {
	s, _ := e.Settings()
	c4, c6 := e.detectConfigs(s)
	v4 = e.det.IPv4(ctx, c4, true)
	if len(s.IPv6Sources) > 0 {
		v6 = e.det.IPv6(ctx, c6, true)
	} else {
		v6 = ipdetect.Result{Code: "off"}
	}
	return
}

type change struct {
	family, old, new string
}

// Check runs one pass: detection (if detect) and the updates of all due entries.
func (e *Engine) Check(ctx context.Context, detect bool) {
	e.runMu.Lock()
	defer e.runMu.Unlock()
	if e.paused() {
		return
	}
	s, err := e.Settings()
	if err != nil {
		slog.Error("settings cannot be read", "error", err)
		return
	}
	entries, err := e.st.Entries(store.EntryFilter{})
	if err != nil {
		slog.Error("entries cannot be read", "error", err)
		return
	}
	need4, need6 := false, false
	for _, en := range entries {
		if en.Enabled {
			need4 = need4 || en.IPVersion != "ipv6"
			need6 = need6 || en.IPVersion != "ipv4"
		}
	}
	var changes []change
	if detect {
		changes = e.detect(ctx, s, need4, need6)
	}
	good := e.processEntries(ctx, s, entries)
	now := e.now()
	for _, c := range changes {
		if c.old == "" {
			continue
		}
		label := map[string]string{"ipv4": "IPv4-Adresse", "ipv6": "IPv6-Adresse", "ipv6_prefix": "IPv6-Präfix"}[c.family]
		e.ev.Send(events.IPChanged, events.Info, "DynDNS: Neue "+label,
			fmt.Sprintf("%s → %s. %s aktualisiert.", c.old, c.new, countEntries(good)),
			map[string]any{"family": c.family, "old_ip": c.old, "new_ip": c.new, "entries": good})
	}
	e.mu.Lock()
	e.lastCheck = now.UnixMilli()
	ip := e.ip
	e.mu.Unlock()
	if err := e.st.SetJSON("ip_state", ip); err != nil {
		slog.Error("ip state cannot be saved", "error", err)
	}
	if now.Sub(e.lastPrune) > 24*time.Hour {
		e.lastPrune = now
		before := now.Add(-time.Duration(s.HistoryDays) * 24 * time.Hour).UnixMilli()
		if err := e.st.PruneHistory(before, maxHistoryRows); err != nil {
			slog.Error("history cannot be pruned", "error", err)
		}
	}
}

func (e *Engine) detect(ctx context.Context, s config.Settings, need4, need6 bool) []change {
	c4, c6 := e.detectConfigs(s)
	var changes []change
	if need4 {
		changes = append(changes, e.applyFamily(ctx, "ipv4", e.det.IPv4(ctx, c4, false), c4)...)
	} else {
		e.setFamily("ipv4", func(f *FamilyState) { f.State = "off" })
	}
	if need6 && len(s.IPv6Sources) > 0 {
		changes = append(changes, e.applyFamily(ctx, "ipv6", e.det.IPv6(ctx, c6, false), c6)...)
	} else {
		e.setFamily("ipv6", func(f *FamilyState) { f.State = "off" })
	}
	return changes
}

func (e *Engine) family(fam string) FamilyState {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if fam == "ipv6" {
		return e.ip.IPv6
	}
	return e.ip.IPv4
}

func (e *Engine) setFamily(fam string, fn func(*FamilyState)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if fam == "ipv6" {
		fn(&e.ip.IPv6)
	} else {
		fn(&e.ip.IPv4)
	}
}

func familyLabel(fam string) string {
	if fam == "ipv6" {
		return "IPv6"
	}
	return "IPv4"
}

// applyFamily merges a detection result into the state, with the consensus rule for HTTP sources.
func (e *Engine) applyFamily(ctx context.Context, fam string, res ipdetect.Result, cfg ipdetect.Config) []change {
	fs := e.family(fam)
	now := e.now().UnixMilli()
	fs.CheckedAt, fs.Sources, fs.Disagree = now, res.Sources, false
	defer func() { e.setFamily(fam, func(f *FamilyState) { *f = fs }) }()

	switch res.Code {
	case "cgnat":
		fs.State, fs.Pending = "cgnat", ""
		fs.Error = "Der Anschluss hat keine öffentliche IPv4-Adresse (CGNAT/DS-Lite). IPv4-Einträge können nicht aktualisiert werden."
		if fs.CGNATNotified != res.CGNAT {
			fs.CGNATNotified = res.CGNAT
			e.ev.Send(events.CGNAT, events.Warning, "DynDNS: Keine öffentliche IPv4-Adresse", fs.Error,
				map[string]any{"ip": res.CGNAT})
		}
		return nil
	case "failed":
		fs.FailCount++
		fs.State = "failed"
		fs.Error = "Keine Quelle hat eine gültige " + familyLabel(fam) + "-Adresse geliefert."
		if fs.FailCount >= detectEventAfter && !fs.FailNotified {
			fs.FailNotified = true
			var srcs []map[string]string
			for _, r := range res.Sources {
				srcs = append(srcs, map[string]string{"id": r.ID, "code": r.Code})
			}
			e.ev.Send(events.DetectionFailed, events.Warning, "DynDNS: "+familyLabel(fam)+"-Adresse nicht ermittelbar",
				fs.Error, map[string]any{"family": fam, "sources": srcs})
			e.addHistory(&store.HistoryItem{At: now, Kind: "detect_failed", Family: fam, Result: "error",
				Code: "detection_failed", Message: fs.Error})
		}
		return nil
	}
	fs.FailCount, fs.FailNotified, fs.Error = 0, false, ""
	if fam == "ipv4" {
		fs.CGNATNotified = ""
	}
	var changes []change
	if res.Address != "" {
		if res.Address == fs.Address {
			fs.State, fs.Pending = "ok", ""
		} else {
			accept := false
			if !strings.HasPrefix(res.Source, "http:") {
				accept = true // interface and FRITZ!Box are local
			} else {
				same, answered := e.det.Confirm(ctx, cfg, fam, res.Address, res.Source)
				switch {
				case same:
					accept = true
				case answered:
					fs.State, fs.Pending, fs.Disagree = "unconfirmed", "", true
					fs.Error = "Die Quellen melden unterschiedliche " + familyLabel(fam) + "-Adressen."
				case fs.Pending == res.Address:
					accept = true // only one source reachable, but it said the same twice
				default:
					fs.State, fs.Pending = "unconfirmed", res.Address
					fs.Error = "Neue " + familyLabel(fam) + "-Adresse wird bei der nächsten Prüfung bestätigt."
				}
			}
			if accept {
				changes = append(changes, change{fam, fs.Address, res.Address})
				fs.Address, fs.Source, fs.Since, fs.State, fs.Pending, fs.Error = res.Address, res.Source, now, "ok", "", ""
			}
		}
	}
	if fam == "ipv6" && res.Prefix != "" {
		prefix := res.Prefix
		if strings.HasPrefix(res.PrefixSource, "http:") { // derived from the host address: follows its acceptance
			prefix = ""
			if a, err := netip.ParseAddr(fs.Address); err == nil {
				prefix = netx.Prefix64(a).String()
			}
		}
		if prefix != "" && prefix != fs.Prefix {
			changes = append(changes, change{"ipv6_prefix", fs.Prefix, prefix})
			fs.Prefix, fs.PrefixSource = prefix, res.PrefixSource
		}
		if res.Address == "" && fs.Prefix != "" {
			fs.State = "ok"
		}
	}
	for _, c := range changes {
		msg := "Neue " + map[string]string{"ipv4": "IPv4-Adresse", "ipv6": "IPv6-Adresse", "ipv6_prefix": "IPv6-Präfix"}[c.family] + "."
		if c.old == "" {
			msg = "Erstmals erkannt."
		}
		e.addHistory(&store.HistoryItem{At: now, Kind: "ip_change", Family: c.family, OldIP: c.old, NewIP: c.new,
			Result: "ok", Message: msg})
	}
	if len(changes) > 0 {
		e.mu.Lock()
		e.ip.LastChangeAt = now
		e.mu.Unlock()
	}
	return changes
}

func (e *Engine) addHistory(h *store.HistoryItem) {
	h.Message = e.red.Redact(h.Message)
	if err := e.st.AddHistory(h); err != nil {
		slog.Error("history cannot be written", "error", err)
	}
}

// Target returns the addresses an entry should point to now ("" = not available or not used).
func (e *Engine) Target(en *store.Entry) (v4, v6 string) {
	ip := e.Status().IP
	if en.IPVersion != "ipv6" && ip.IPv4.State != "cgnat" {
		v4 = ip.IPv4.Address
	}
	if en.IPVersion != "ipv4" {
		if en.IPv6Mode == "prefix" {
			p, err1 := netip.ParsePrefix(ip.IPv6.Prefix)
			iid, err2 := netx.ParseIID(en.IPv6IID)
			if err1 == nil && err2 == nil {
				if a, err := netx.Combine(p, iid); err == nil {
					v6 = a.String()
				}
			}
		} else {
			v6 = ip.IPv6.Address
		}
	}
	return
}

// processEntries updates the due entries: accounts in parallel (at most 4), the entries of one
// account one after another. It returns the number of successful updates.
func (e *Engine) processEntries(ctx context.Context, s config.Settings, entries []*store.Entry) int {
	byAccount := map[int64][]*store.Entry{}
	var order []int64
	for _, en := range entries {
		if _, ok := byAccount[en.AccountID]; !ok {
			order = append(order, en.AccountID)
		}
		byAccount[en.AccountID] = append(byAccount[en.AccountID], en)
	}
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		good int
		sem  = make(chan struct{}, parallelAccounts)
	)
	for _, id := range order {
		wg.Add(1)
		sem <- struct{}{}
		go func(id int64, list []*store.Entry) {
			defer wg.Done()
			defer func() { <-sem }()
			n := e.processAccount(ctx, s, id, list)
			mu.Lock()
			good += n
			mu.Unlock()
		}(id, byAccount[id])
	}
	wg.Wait()
	return good
}

func (e *Engine) processAccount(ctx context.Context, s config.Settings, accountID int64, list []*store.Entry) int {
	good := 0
	sent := false
	for _, en := range list {
		if ctx.Err() != nil {
			return good
		}
		acct, err := e.st.Account(accountID)
		if err != nil {
			continue
		}
		if sent && e.AccountSpacing > 0 && e.due(s, en, acct) {
			e.sleep(ctx, e.AccountSpacing)
		}
		attempted, ok, stop := e.processEntry(ctx, s, en, acct)
		sent = sent || attempted
		if ok {
			good++
		}
		if stop {
			return good
		}
	}
	return good
}

// due is a cheap pre-check whether processEntry would send a request (for the spacing).
func (e *Engine) due(s config.Settings, en *store.Entry, acct *store.Account) bool {
	if !en.Enabled || en.State == "blocked" || acct.State == "auth_failed" {
		return false
	}
	return en.ForceUpdate || en.NextAttemptAt <= e.now().UnixMilli()
}

// processEntry handles one entry. attempted: a request was sent; ok: it succeeded; stop: no
// further requests for this account in this pass (bad credentials, abuse).
func (e *Engine) processEntry(ctx context.Context, s config.Settings, en *store.Entry, acct *store.Account) (attempted, ok, stop bool) {
	now := e.now()
	nowMS := now.UnixMilli()
	save := func() {
		_, err := e.st.SaveEntryRuntime(en)
		e.mu.Lock()
		defer e.mu.Unlock()
		if err != nil {
			// Keep the result: without it the next check would send the same address again.
			if _, known := e.unsaved[en.ID]; !known {
				slog.Error("entry cannot be saved", "entry", en.ID, "error", err)
			}
			e.unsaved[en.ID] = *en
			return
		}
		delete(e.unsaved, en.ID) // saved, or edited in the meantime (the edit wins)
	}
	e.mu.Lock()
	kept, unsaved := e.unsaved[en.ID]
	e.mu.Unlock()
	if unsaved {
		if kept.UpdatedAt == en.UpdatedAt { // not edited since: the database is behind, not the entry
			opts := en.Options
			*en = kept
			en.Options = opts
			save() // try again
		} else {
			e.mu.Lock()
			delete(e.unsaved, en.ID)
			e.mu.Unlock()
		}
	}
	if !en.Enabled {
		if en.State != "disabled" {
			en.State = "disabled"
			save()
		}
		return
	}
	if en.State == "blocked" {
		return
	}
	if acct.State == "auth_failed" {
		en.State, en.BlockReason, en.LastError = "blocked", "badauth", acct.StateMessage
		save()
		return
	}
	if acct.PausedUntil > nowMS {
		return
	}
	p, found := e.providers[acct.Provider]
	if !found {
		e.block(en, "config", "Unbekannter Anbieter.")
		save()
		return
	}
	if acct.SecretsError {
		e.block(en, "config", "Die Zugangsdaten können nicht entschlüsselt werden (anderer Schlüssel?). Bitte im Konto neu eingeben.")
		save()
		return
	}

	t4, t6 := e.Target(en)
	want4, want6 := en.IPVersion != "ipv6", en.IPVersion != "ipv4"
	send4, send6 := want4 && t4 != "", want6 && t6 != ""
	if !send4 && !send6 {
		return // nothing known yet for the families this entry needs
	}
	keep4 := "" // the published IPv4 for a provider that cannot leave it out
	if want4 && !send4 && p.Info().NeedsIPv4 {
		if en.LastIPv4 == "" {
			return // nothing to keep yet: wait for an IPv4
		}
		keep4 = en.LastIPv4
	}
	changed := (send4 && t4 != en.LastIPv4) || (send6 && t6 != en.LastIPv6)
	refresh := en.LastUpdateAt == 0 ||
		(s.ForceUpdateDays > 0 && now.Sub(time.UnixMilli(en.LastUpdateAt)) > time.Duration(s.ForceUpdateDays)*24*time.Hour)
	if !changed && !refresh && !en.ForceUpdate && s.DNSVerify && en.State == "ok" {
		refresh = e.dnsStale(ctx, en, send4, t4, send6, t6)
	}
	if !changed && !refresh && !en.ForceUpdate {
		if en.State == "pending" || en.State == "retrying" {
			en.State, en.FailCount, en.NextAttemptAt = "ok", 0, 0
			save()
		}
		return
	}
	if en.NextAttemptAt > nowMS && !en.ForceUpdate {
		return // backoff
	}
	if n, err := e.st.CountUpdates(en.ID, now.Add(-24*time.Hour).UnixMilli()); err == nil && n >= s.MaxUpdatesPerDay {
		e.block(en, "limit", "Zu viele Aktualisierungen in 24 Stunden – bitte Einstellungen prüfen.")
		save()
		e.notifyBlocked(en, acct)
		return
	}

	trigger := "forced"
	switch {
	case en.ForceUpdate:
		trigger = "manual"
	case en.FailCount > 0:
		trigger = "retry"
	case changed:
		trigger = "change"
	}
	req := provider.Request{Hostname: en.Hostname, Config: acct.Config, Secrets: acct.Secrets, Options: en.Options,
		State: en.ProviderState}
	var olds, news []string
	family := "both"
	if send4 {
		req.IPv4 = t4
		olds, news = append(olds, en.LastIPv4), append(news, t4)
		family = "ipv4"
	} else if keep4 != "" {
		req.IPv4 = keep4 // unchanged, not part of this update
	}
	if send6 {
		req.IPv6 = t6
		olds, news = append(olds, en.LastIPv6), append(news, t6)
		if send4 {
			family = "both"
		} else {
			family = "ipv6"
		}
	}
	uctx, cancel := context.WithTimeout(ctx, updateTimeout)
	start := time.Now()
	res := p.Update(uctx, e.client, req)
	cancel()
	dur := time.Since(start).Milliseconds()
	attempted = true
	res.Message = e.red.Redact(res.Message)
	if res.Message == "" {
		res.Message = provider.Message(res.Code)
	}
	now = e.now()
	nowMS = now.UnixMilli()
	en.LastAttemptAt = nowMS
	if res.State != nil {
		en.ProviderState = res.State
	}
	hist := &store.HistoryItem{At: nowMS, Kind: "update", EntryID: en.ID, Hostname: en.Hostname, Provider: acct.Provider,
		Family: family, OldIP: strings.Trim(strings.Join(olds, ","), ","), NewIP: strings.Join(news, ","), Trigger: trigger,
		Result: "ok", Code: res.Code, Message: res.Message, DurationMS: dur}
	slog.Info("update", "entry", en.ID, "host", en.Hostname, "provider", acct.Provider, "code", res.Code)

	switch res.Class {
	case provider.ClassOK:
		ok = true
		if send4 {
			en.LastIPv4 = t4
		}
		if send6 {
			en.LastIPv6 = t6
		}
		if en.FailedNotified {
			down := (nowMS - en.FailedSince) / 60000
			e.ev.Send(events.UpdateRecovered, events.Info, "DynDNS: "+en.Hostname+" wird wieder aktualisiert",
				fmt.Sprintf("Nach %d Minuten mit Fehlern funktioniert die Aktualisierung wieder.", down),
				map[string]any{"entry_id": en.ID, "hostname": en.Hostname, "down_minutes": down})
		}
		en.State, en.BlockReason, en.LastUpdateAt, en.FailCount, en.NextAttemptAt, en.LastError = "ok", "", nowMS, 0, 0, ""
		en.FailedNotified, en.FailedSince, en.ForceUpdate = false, 0, false
		e.mu.Lock()
		delete(e.dnsMismatch, en.ID)
		e.mu.Unlock()
	case provider.ClassTransient:
		hist.Result = "error"
		en.FailCount++
		if en.FailedSince == 0 {
			en.FailedSince = nowMS
		}
		wait := backoffFor(en.FailCount)
		if ra := min(res.RetryAfter, maxRetryAfter); ra > wait {
			wait = ra
		}
		en.State, en.NextAttemptAt, en.LastError, en.ForceUpdate = "retrying", now.Add(wait).UnixMilli(), res.Message, false
		if en.FailCount >= failEventAfter && !en.FailedNotified {
			en.FailedNotified = true
			e.ev.Send(events.UpdateFailed, events.Warning, "DynDNS: "+en.Hostname+" kann nicht aktualisiert werden",
				fmt.Sprintf("%d Versuche in Folge fehlgeschlagen: %s", en.FailCount, res.Message),
				map[string]any{"entry_id": en.ID, "hostname": en.Hostname, "provider": acct.Provider, "code": res.Code})
		}
	case provider.ClassAuth:
		hist.Result = "blocked"
		stop = true
		e.addHistory(hist)
		e.authFailed(acct, res.Message)
		return
	default: // entry, abuse
		hist.Result = "blocked"
		reason := blockReason(res.Code)
		e.block(en, reason, res.Message)
		if res.Class == provider.ClassAbuse {
			stop = true
			if res.Code == "abuse" {
				acct.PausedUntil = now.Add(abusePause).UnixMilli()
				if _, err := e.st.SaveAccountRuntime(acct); err != nil {
					slog.Error("account cannot be saved", "error", err)
				}
			}
		}
		e.addHistory(hist)
		save()
		e.notifyBlocked(en, acct)
		return
	}
	e.addHistory(hist)
	save()
	return
}

func blockReason(code string) string {
	switch code {
	case "badauth", "nohost", "notfqdn", "numhost", "notyours", "abuse", "badagent", "limit":
		return code
	}
	return "config"
}

func (e *Engine) block(en *store.Entry, reason, msg string) {
	en.State, en.BlockReason, en.LastError, en.NextAttemptAt, en.ForceUpdate = "blocked", reason, msg, 0, false
}

func (e *Engine) notifyBlocked(en *store.Entry, acct *store.Account) {
	e.ev.Send(events.EntryBlocked, events.Critical, "DynDNS: "+en.Hostname+" ist angehalten",
		en.LastError+" Der Eintrag wird erst nach einer Änderung oder „Erneut versuchen“ wieder aktualisiert.",
		map[string]any{"entry_id": en.ID, "hostname": en.Hostname, "provider": acct.Provider, "reason": en.BlockReason})
}

func (e *Engine) authFailed(acct *store.Account, msg string) {
	acct.State, acct.StateMessage, acct.StateAt = "auth_failed", msg, e.now().UnixMilli()
	saved, err := e.st.SaveAccountRuntime(acct)
	if err != nil || !saved {
		return // edited in the meantime: the new credentials get their own attempt
	}
	n, err := e.st.BlockAccountEntries(acct.ID, "badauth", msg)
	if err != nil {
		slog.Error("entries cannot be blocked", "account", acct.ID, "error", err)
	}
	e.ev.Send(events.AuthFailed, events.Critical, "DynDNS: Anmeldung bei "+e.providerName(acct.Provider)+" fehlgeschlagen",
		fmt.Sprintf("Das Konto „%s“ wurde abgelehnt. %s angehalten, bis die Zugangsdaten geändert werden.", acct.Name,
			entriesAre(n)),
		map[string]any{"account_id": acct.ID, "account": acct.Name, "provider": acct.Provider, "entries": n})
}

// countEntries returns "1 Eintrag" or "n Einträge".
func countEntries(n int) string {
	if n == 1 {
		return "1 Eintrag"
	}
	return fmt.Sprintf("%d Einträge", n)
}

// entriesAre returns "1 Eintrag ist" or "n Einträge sind".
func entriesAre(n int) string {
	if n == 1 {
		return "1 Eintrag ist"
	}
	return countEntries(n) + " sind"
}

func (e *Engine) providerName(id string) string {
	if p, ok := e.providers[id]; ok {
		return p.Info().Name
	}
	return id
}

// dnsStale reports whether public DNS disagreed with the stored addresses for more than
// dnsMismatchChecks checks in a row. The same address is repeated at most dnsMaxRepeats times:
// an answer that never matches (a proxying provider, a resolver that rewrites) would otherwise
// send it every few checks, until the provider or the daily limit stops the entry.
func (e *Engine) dnsStale(ctx context.Context, en *store.Entry, send4 bool, t4 string, send6 bool, t6 string) bool {
	match := func(network, want string) bool {
		c, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		addrs, err := e.resolver(c, network, en.Hostname)
		if err != nil {
			return true // no answer is no evidence
		}
		for _, a := range addrs {
			if a.Unmap().String() == want {
				return true
			}
		}
		return false
	}
	ok := (!send4 || match("ip4", t4)) && (!send6 || match("ip6", t6))
	target := t4 + "|" + t6
	e.mu.Lock()
	defer e.mu.Unlock()
	if ok {
		delete(e.dnsMismatch, en.ID)
		if _, found := e.dnsRepeats[en.ID]; found {
			delete(e.dnsRepeats, en.ID)
			e.saveRepeats()
		}
		return false
	}
	e.dnsMismatch[en.ID]++
	if e.dnsMismatch[en.ID] <= dnsMismatchChecks {
		return false
	}
	delete(e.dnsMismatch, en.ID)
	r := e.dnsRepeats[en.ID]
	if r.Target != target { // another address: its own repeats
		r = dnsRepeat{Target: target}
	}
	if r.Repeats >= dnsMaxRepeats {
		if !r.Held {
			r.Held = true
			e.dnsRepeats[en.ID] = r
			e.saveRepeats()
			slog.Warn("public DNS keeps another address: not repeating the update", "entry", en.ID, "host", en.Hostname)
		}
		return false
	}
	r.Repeats++
	e.dnsRepeats[en.ID] = r
	e.saveRepeats()
	return true
}

// dnsRepeat counts the updates the DNS check repeated for one target ("ipv4|ipv6").
type dnsRepeat struct {
	Target  string `json:"target"`
	Repeats int    `json:"repeats"`
	Held    bool   `json:"held"` // the DNS still differs after the last repeat: no more repeats
}

// saveRepeats persists dnsRepeats (caller holds mu).
func (e *Engine) saveRepeats() {
	if err := e.st.SetJSON("dns_repeats", e.dnsRepeats); err != nil {
		slog.Error("DNS check state cannot be saved", "error", err)
	}
}

// DNSHeld returns the entries whose address the DNS check no longer repeats because the
// public DNS keeps answering with another one.
func (e *Engine) DNSHeld() map[int64]bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := map[int64]bool{}
	for id, r := range e.dnsRepeats {
		if r.Held {
			out[id] = true
		}
	}
	return out
}

// releaseRepeatBlocks releases entries that the daily limit stopped because the DNS check kept
// repeating the same address (before v1.7): most of their last updates are such repeats. They
// continue normally; the repeats no longer count against the limit.
func (e *Engine) releaseRepeatBlocks() {
	entries, err := e.st.Entries(store.EntryFilter{})
	if err != nil {
		slog.Error("entries cannot be read", "error", err)
		return
	}
	for _, en := range entries {
		if en.State != "blocked" || en.BlockReason != "limit" {
			continue
		}
		items, err := e.st.History(store.HistoryFilter{EntryID: en.ID, Kind: "update", Limit: 50})
		if err != nil || len(items) == 0 {
			continue
		}
		repeats := 0
		for _, h := range items {
			if store.IsRepeat(h) {
				repeats++
			}
		}
		if repeats*2 < len(items) {
			continue // stopped by real changes: stays as it is
		}
		en.State, en.BlockReason, en.LastError, en.FailCount, en.NextAttemptAt = "pending", "", "", 0, 0
		en.FailedNotified, en.FailedSince = false, 0
		if saved, err := e.st.SaveEntryRuntime(en); err != nil || !saved {
			slog.Error("entry cannot be released", "entry", en.ID, "error", err)
			continue
		}
		slog.Info("entry released: it was stopped by repeated updates of the same address", "entry", en.ID, "host", en.Hostname)
	}
}

// publicResolver asks a public resolver, not the LAN's (which might answer from a local zone).
func publicResolver(ctx context.Context, network, host string) ([]netip.Addr, error) {
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		d := net.Dialer{Timeout: 3 * time.Second}
		return d.DialContext(ctx, "udp", "1.1.1.1:53")
	}}
	return r.LookupNetIP(ctx, network, host)
}
