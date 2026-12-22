package engine

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pk95dyndns/internal/config"
	"pk95dyndns/internal/events"
	"pk95dyndns/internal/ipdetect"
	"pk95dyndns/internal/netx"
	"pk95dyndns/internal/provider"
	"pk95dyndns/internal/secrets"
	"pk95dyndns/internal/store"
)

const sentinel = "sentinel-secret-7f3a9c"

var ctx = context.Background()

type fakeProv struct {
	mu        sync.Mutex
	calls     []provider.Request
	next      func(provider.Request) provider.Result
	needsIPv4 bool // like DuckDNS
}

func (f *fakeProv) Info() provider.Info {
	return provider.Info{ID: "fake", Name: "Fake", IPVersions: []string{"ipv4", "ipv6", "both"}, NeedsIPv4: f.needsIPv4}
}

func (f *fakeProv) Update(_ context.Context, _ *provider.Client, r provider.Request) provider.Result {
	f.mu.Lock()
	f.calls = append(f.calls, r)
	next := f.next
	f.mu.Unlock()
	if next == nil {
		return provider.Result{Class: provider.ClassOK, Code: "good"}
	}
	return next(r)
}

func (f *fakeProv) Test(context.Context, *provider.Client, provider.Request) provider.TestResult {
	return provider.TestResult{}
}

func (f *fakeProv) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeProv) last() provider.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[len(f.calls)-1]
}

func (f *fakeProv) set(fn func(provider.Request) provider.Result) {
	f.mu.Lock()
	f.next = fn
	f.mu.Unlock()
}

type evRec struct {
	mu   sync.Mutex
	list []string
	text []string
}

func (r *evRec) Send(typ, _, title, body string, data map[string]any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.list = append(r.list, typ)
	r.text = append(r.text, fmt.Sprint(title, body, data))
}

func (r *evRec) count(typ string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, t := range r.list {
		if t == typ {
			n++
		}
	}
	return n
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// ipServer answers with whatever address it currently holds ("" = HTTP 500).
type ipServer struct {
	url  string
	addr atomic.Value
}

func newIPServer(t *testing.T, addr string) *ipServer {
	s := &ipServer{}
	s.addr.Store(addr)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		a := s.addr.Load().(string)
		if a == "" {
			w.WriteHeader(500)
			return
		}
		fmt.Fprint(w, a)
	}))
	t.Cleanup(srv.Close)
	s.url = srv.URL
	return s
}

type harness struct {
	t      *testing.T
	dir    string
	st     *store.Store
	eng    *Engine
	prov   *fakeProv
	ev     *evRec
	clk    *clock
	a, b   *ipServer
	acct   *store.Account
	det    *ipdetect.Detector
	dnsAns atomic.Value // "" = public DNS has the current address
}

func newHarness(t *testing.T, mutate func(*config.Settings)) *harness {
	t.Helper()
	netx.AllowDocumentation = true
	t.Cleanup(func() { netx.AllowDocumentation = false })
	h := &harness{t: t, dir: t.TempDir(), prov: &fakeProv{}, ev: &evRec{},
		clk: &clock{t: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)}}
	box, _ := secrets.NewBox(bytes.Repeat([]byte{3}, 32))
	var err error
	h.st, err = store.Open(filepath.Join(h.dir, "t.db"), box)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.st.Close() })
	h.a = newIPServer(t, "203.0.113.10")
	h.b = newIPServer(t, "203.0.113.10")
	s := config.Defaults()
	s.IPv4Services = []string{h.a.url, h.b.url}
	s.IPv6Sources = []string{}
	if mutate != nil {
		mutate(&s)
	}
	if err := h.st.SetJSON("settings", s); err != nil {
		t.Fatal(err)
	}
	h.det = ipdetect.New("test")
	h.det.HTTP6 = h.det.HTTP4
	h.det.IfInet6Path = filepath.Join(h.dir, "if_inet6")
	h.det.RoutePath = filepath.Join(h.dir, "ipv6_route")
	h.acct = &store.Account{Name: "Test", Provider: "fake", Config: map[string]string{"username": "user1"},
		Secrets: map[string]string{"password": sentinel}, State: "ok"}
	if err := h.st.CreateAccount(h.acct, h.ms()); err != nil {
		t.Fatal(err)
	}
	h.dnsAns.Store("")
	h.start()
	return h
}

// start creates a (new) engine on the same store, as after a restart.
func (h *harness) start() {
	var err error
	h.eng, err = New(Options{Store: h.st, Providers: []provider.Provider{h.prov}, Client: provider.NewClient("test"),
		Detector: h.det, Events: h.ev, Now: h.clk.Now, Sleep: func(context.Context, time.Duration) {},
		Resolver: h.resolve})
	if err != nil {
		h.t.Fatal(err)
	}
	h.eng.AccountSpacing = 0
}

func (h *harness) resolve(_ context.Context, network, _ string) ([]netip.Addr, error) {
	a := h.dnsAns.Load().(string)
	if a == "" {
		a = h.eng.Status().IP.IPv4.Address
		if network == "ip6" {
			a = h.eng.Status().IP.IPv6.Address
		}
	}
	return []netip.Addr{netip.MustParseAddr(a)}, nil
}

func (h *harness) ms() int64 { return h.clk.Now().UnixMilli() }

func (h *harness) addEntry(host, version string, mut func(*store.Entry)) *store.Entry {
	h.t.Helper()
	e := &store.Entry{Hostname: host, AccountID: h.acct.ID, IPVersion: version, IPv6Mode: "host", Enabled: true,
		State: "pending", Options: map[string]any{}}
	if mut != nil {
		mut(e)
	}
	if err := h.st.CreateEntry(e, h.ms()); err != nil {
		h.t.Fatal(err)
	}
	return e
}

func (h *harness) entry(id int64) *store.Entry {
	h.t.Helper()
	e, err := h.st.Entry(id)
	if err != nil {
		h.t.Fatal(err)
	}
	return e
}

func (h *harness) check() { h.eng.Check(ctx, true) }

func (h *harness) setIP(addr string) {
	h.a.addr.Store(addr)
	h.b.addr.Store(addr)
}

func (h *harness) history(kind string) []store.HistoryItem {
	items, err := h.st.History(store.HistoryFilter{Limit: 200, Kind: kind})
	if err != nil {
		h.t.Fatal(err)
	}
	return items
}

func transient(code string, retry time.Duration) func(provider.Request) provider.Result {
	return func(provider.Request) provider.Result {
		return provider.Result{Class: provider.ClassTransient, Code: code, RetryAfter: retry}
	}
}

func TestUpdateOnlyOnChangeAndForced(t *testing.T) {
	h := newHarness(t, nil)
	e := h.addEntry("home.example.com", "ipv4", nil)
	h.check()
	if h.prov.count() != 1 || h.prov.last().IPv4 != "203.0.113.10" || h.prov.last().Secrets["password"] != sentinel {
		t.Fatalf("first update: %d %+v", h.prov.count(), h.prov.calls)
	}
	got := h.entry(e.ID)
	if got.State != "ok" || got.LastIPv4 != "203.0.113.10" || got.LastUpdateAt != h.ms() {
		t.Fatalf("entry %+v", got)
	}
	if h.ev.count(events.IPChanged) != 0 {
		t.Error("first detection must not send ip.changed")
	}
	// Same address: no request.
	h.clk.add(5 * time.Minute)
	h.check()
	if h.prov.count() != 1 {
		t.Fatalf("update without change: %d", h.prov.count())
	}
	// New address, confirmed by both services.
	h.clk.add(5 * time.Minute)
	h.setIP("203.0.113.11")
	h.check()
	if h.prov.count() != 2 || h.prov.last().IPv4 != "203.0.113.11" || h.ev.count(events.IPChanged) != 1 ||
		!strings.Contains(h.ev.text[len(h.ev.text)-1], "1 Eintrag aktualisiert") {
		t.Fatalf("change: %d events %v", h.prov.count(), h.ev.list)
	}
	ups := h.history("update")
	if len(ups) != 2 || ups[0].Trigger != "change" || ups[0].OldIP != "203.0.113.10" || ups[0].NewIP != "203.0.113.11" {
		t.Fatalf("history %+v", ups)
	}
	// Forced refresh after force_update_days (7).
	h.clk.add(7*24*time.Hour + time.Minute)
	h.check()
	if h.prov.count() != 3 || h.history("update")[0].Trigger != "forced" {
		t.Fatalf("forced: %d", h.prov.count())
	}
	if ips := h.history("ip_change"); len(ips) != 2 || ips[1].Message != "Erstmals erkannt." {
		t.Fatalf("ip history %+v", ips)
	}
}

func TestNoUpdateAfterRestart(t *testing.T) {
	h := newHarness(t, nil)
	h.addEntry("home.example.com", "ipv4", nil)
	h.check()
	h.start()
	h.clk.add(time.Minute)
	h.check()
	if h.prov.count() != 1 {
		t.Fatalf("restart caused an update: %d", h.prov.count())
	}
	if h.eng.Status().IP.IPv4.Address != "203.0.113.10" {
		t.Fatalf("ip state not restored: %+v", h.eng.Status().IP.IPv4)
	}
}

func TestBackoffEventsAndRecovery(t *testing.T) {
	h := newHarness(t, nil)
	e := h.addEntry("home.example.com", "ipv4", nil)
	h.prov.set(transient("http_500", 0))
	h.check()
	got := h.entry(e.ID)
	if got.State != "retrying" || got.FailCount != 1 || got.NextAttemptAt != h.clk.Now().Add(time.Minute).UnixMilli() {
		t.Fatalf("first failure: %+v", got)
	}
	h.clk.add(30 * time.Second)
	h.check()
	if h.prov.count() != 1 {
		t.Fatal("retried during backoff")
	}
	waits := []time.Duration{30 * time.Second, 2 * time.Minute, 5 * time.Minute}
	for i, w := range waits {
		h.clk.add(w)
		h.check()
		if h.prov.count() != i+2 {
			t.Fatalf("retry %d not sent", i+1)
		}
	}
	if got := h.entry(e.ID); got.FailCount != 4 || got.NextAttemptAt != h.clk.Now().Add(10*time.Minute).UnixMilli() {
		t.Fatalf("after 4 failures: %+v", got)
	}
	if h.ev.count(events.UpdateFailed) != 1 {
		t.Fatalf("update.failed events: %v", h.ev.list)
	}
	if h.history("update")[0].Trigger != "retry" {
		t.Error("trigger not retry")
	}
	h.prov.set(nil)
	h.clk.add(10 * time.Minute)
	h.check()
	got = h.entry(e.ID)
	if got.State != "ok" || got.FailCount != 0 || got.FailedNotified || h.ev.count(events.UpdateRecovered) != 1 {
		t.Fatalf("recovery: %+v %v", got, h.ev.list)
	}
}

func TestRetryAfterAnd911(t *testing.T) {
	h := newHarness(t, nil)
	e := h.addEntry("home.example.com", "ipv4", nil)
	h.prov.set(transient("911", 30*time.Minute))
	h.check()
	if got := h.entry(e.ID); got.NextAttemptAt != h.clk.Now().Add(30*time.Minute).UnixMilli() {
		t.Fatalf("911: next %d", got.NextAttemptAt)
	}
	h.prov.set(transient("http_429", 48*time.Hour))
	h.clk.add(31 * time.Minute)
	h.check()
	if got := h.entry(e.ID); got.NextAttemptAt != h.clk.Now().Add(6*time.Hour).UnixMilli() {
		t.Fatalf("Retry-After not capped at 6 h: %v", time.UnixMilli(got.NextAttemptAt).Sub(h.clk.Now()))
	}
}

func TestBadAuthBlocksAccount(t *testing.T) {
	h := newHarness(t, nil)
	e1 := h.addEntry("a.example.com", "ipv4", nil)
	e2 := h.addEntry("b.example.com", "ipv4", nil)
	h.prov.set(func(provider.Request) provider.Result {
		return provider.Result{Class: provider.ClassAuth, Code: "badauth", Message: "rejected: " + sentinel}
	})
	h.check()
	if h.prov.count() != 1 {
		t.Fatalf("second request after badauth: %d", h.prov.count())
	}
	acct, _ := h.st.Account(h.acct.ID)
	if acct.State != "auth_failed" || strings.Contains(acct.StateMessage, sentinel) {
		t.Fatalf("account %+v", acct)
	}
	for _, id := range []int64{e1.ID, e2.ID} {
		if got := h.entry(id); got.State != "blocked" || got.BlockReason != "badauth" || strings.Contains(got.LastError, sentinel) {
			t.Fatalf("entry %d: %+v", id, got)
		}
	}
	if h.ev.count(events.AuthFailed) != 1 || !strings.Contains(h.ev.text[len(h.ev.text)-1], "2 Einträge sind angehalten") {
		t.Fatalf("events %v %v", h.ev.list, h.ev.text)
	}
	h.clk.add(time.Hour)
	h.check()
	if h.prov.count() != 1 || h.ev.count(events.AuthFailed) != 1 {
		t.Fatal("blocked account was retried")
	}
	// New credentials (as the API does): both entries run again.
	h.prov.set(nil)
	acct.State, acct.StateMessage, acct.UpdatedAt = "ok", "", h.ms()
	if err := h.st.SaveAccount(acct); err != nil {
		t.Fatal(err)
	}
	if err := h.st.UnblockAccountEntries(acct.ID, h.ms()); err != nil {
		t.Fatal(err)
	}
	h.check()
	if h.prov.count() != 3 || h.entry(e1.ID).State != "ok" || h.entry(e2.ID).State != "ok" {
		t.Fatalf("after new credentials: %d", h.prov.count())
	}
}

func TestEntryBlockAndAbuse(t *testing.T) {
	h := newHarness(t, nil)
	e1 := h.addEntry("a.example.com", "ipv4", nil)
	e2 := h.addEntry("b.example.com", "ipv4", nil)
	h.prov.set(func(r provider.Request) provider.Result {
		if r.Hostname == "a.example.com" {
			return provider.Result{Class: provider.ClassEntry, Code: "nohost"}
		}
		return provider.Result{Class: provider.ClassOK, Code: "good"}
	})
	h.check()
	if got := h.entry(e1.ID); got.State != "blocked" || got.BlockReason != "nohost" || got.LastError == "" {
		t.Fatalf("e1 %+v", got)
	}
	if h.entry(e2.ID).State != "ok" || h.ev.count(events.EntryBlocked) != 1 {
		t.Fatal("e2 not updated or no event")
	}
	h.clk.add(8 * 24 * time.Hour)
	h.prov.set(func(provider.Request) provider.Result {
		return provider.Result{Class: provider.ClassAbuse, Code: "abuse"}
	})
	n := h.prov.count()
	h.check()
	if h.prov.count() != n+1 {
		t.Fatalf("blocked entry was sent: %d", h.prov.count()-n)
	}
	acct, _ := h.st.Account(h.acct.ID)
	if acct.PausedUntil != h.clk.Now().Add(24*time.Hour).UnixMilli() || h.entry(e2.ID).BlockReason != "abuse" {
		t.Fatalf("abuse: %+v", acct)
	}
	e3 := h.addEntry("c.example.com", "ipv4", nil)
	h.prov.set(nil)
	h.clk.add(23 * time.Hour)
	h.check()
	if h.prov.count() != n+1 {
		t.Fatal("request during the abuse pause")
	}
	h.clk.add(2 * time.Hour)
	h.check()
	if h.prov.count() != n+2 || h.entry(e3.ID).State != "ok" {
		t.Fatalf("after pause: %d", h.prov.count())
	}
}

func TestDailyLimit(t *testing.T) {
	h := newHarness(t, func(s *config.Settings) { s.MaxUpdatesPerDay = 2 })
	e := h.addEntry("home.example.com", "ipv4", nil)
	for i, ip := range []string{"203.0.113.10", "203.0.113.11", "203.0.113.12"} {
		h.setIP(ip)
		h.check()
		h.clk.add(10 * time.Minute)
		if i < 2 && h.prov.count() != i+1 {
			t.Fatalf("update %d missing", i)
		}
	}
	if got := h.entry(e.ID); h.prov.count() != 2 || got.State != "blocked" || got.BlockReason != "limit" {
		t.Fatalf("limit: %d %+v", h.prov.count(), got)
	}
}

func TestConsensus(t *testing.T) {
	h := newHarness(t, nil)
	e := h.addEntry("home.example.com", "ipv4", nil)
	h.check()
	h.a.addr.Store("203.0.113.20")
	h.b.addr.Store("203.0.113.21")
	h.check()
	st := h.eng.Status().IP.IPv4
	if st.State != "unconfirmed" || !st.Disagree || st.Address != "203.0.113.10" || h.prov.count() != 1 {
		t.Fatalf("disagree: %+v", st)
	}
	// Only one service answers: the new address is taken when it repeats.
	h.b.addr.Store("")
	h.check()
	if st := h.eng.Status().IP.IPv4; st.State != "unconfirmed" || st.Pending != "203.0.113.20" || h.prov.count() != 1 {
		t.Fatalf("pending: %+v", st)
	}
	h.check()
	if st := h.eng.Status().IP.IPv4; st.State != "ok" || st.Address != "203.0.113.20" || h.entry(e.ID).LastIPv4 != "203.0.113.20" {
		t.Fatalf("accepted: %+v", st)
	}
}

func TestDetectionFailedAndCGNAT(t *testing.T) {
	h := newHarness(t, nil)
	h.addEntry("home.example.com", "ipv4", nil)
	h.setIP("")
	for range 4 {
		h.check()
	}
	if h.ev.count(events.DetectionFailed) != 1 || h.prov.count() != 0 || h.eng.Status().IP.IPv4.State != "failed" {
		t.Fatalf("detection failed: %v", h.ev.list)
	}
	h.setIP("100.64.1.1")
	h.check()
	h.check()
	if h.ev.count(events.CGNAT) != 1 || h.prov.count() != 0 || h.eng.Status().IP.IPv4.State != "cgnat" {
		t.Fatalf("cgnat: %v", h.ev.list)
	}
}

func TestEditDuringUpdateWins(t *testing.T) {
	h := newHarness(t, nil)
	e := h.addEntry("home.example.com", "ipv4", nil)
	h.prov.set(func(provider.Request) provider.Result {
		cur, _ := h.st.Entry(e.ID)
		cur.Hostname, cur.UpdatedAt = "new.example.com", cur.UpdatedAt+1
		if err := h.st.SaveEntry(cur); err != nil {
			t.Error(err)
		}
		return provider.Result{Class: provider.ClassOK, Code: "good"}
	})
	h.check()
	got := h.entry(e.ID)
	if got.Hostname != "new.example.com" || got.LastIPv4 != "" || got.State != "pending" {
		t.Fatalf("engine overwrote an edit: %+v", got)
	}
}

func TestIPv6PrefixModeAndDisabled(t *testing.T) {
	h := newHarness(t, func(s *config.Settings) { s.IPv6Sources = []string{"interface"}; s.IPv6Interface = "eth0" })
	fixture := "20010db8123456780000000000000010 02 40 00 80     eth0\n"
	if err := os.WriteFile(h.det.IfInet6Path, []byte(fixture), 0o600); err != nil {
		t.Fatal(err)
	}
	e := h.addEntry("nas.example.com", "ipv6", func(e *store.Entry) { e.IPv6Mode, e.IPv6IID = "prefix", "::211:32ff:fe12:3456" })
	off := h.addEntry("off.example.com", "both", func(e *store.Entry) { e.Enabled = false })
	h.check()
	if h.prov.count() != 1 || h.prov.last().IPv6 != "2001:db8:1234:5678:211:32ff:fe12:3456" || h.prov.last().IPv4 != "" {
		t.Fatalf("prefix mode: %+v", h.prov.calls)
	}
	if h.entry(e.ID).LastIPv6 != "2001:db8:1234:5678:211:32ff:fe12:3456" || h.entry(off.ID).State != "disabled" {
		t.Fatal("state not saved")
	}
	// Only IPv6 entries enabled: IPv4 is not detected.
	if h.eng.Status().IP.IPv4.State != "off" {
		t.Fatalf("ipv4 state %q", h.eng.Status().IP.IPv4.State)
	}
	// A new prefix moves the entry.
	fixture = "20010db8abcd00010000000000000010 02 40 00 80     eth0\n"
	if err := os.WriteFile(h.det.IfInet6Path, []byte(fixture), 0o600); err != nil {
		t.Fatal(err)
	}
	h.check()
	if h.prov.count() != 2 || h.prov.last().IPv6 != "2001:db8:abcd:1:211:32ff:fe12:3456" {
		t.Fatalf("new prefix: %+v", h.prov.last())
	}
	if !slices.ContainsFunc(h.history("ip_change"), func(i store.HistoryItem) bool { return i.Family == "ipv6_prefix" && i.OldIP != "" }) {
		t.Error("no prefix change in the history")
	}
}

func TestManualForceAndPause(t *testing.T) {
	h := newHarness(t, nil)
	e := h.addEntry("home.example.com", "ipv4", nil)
	h.check()
	cur := h.entry(e.ID)
	cur.ForceUpdate = true
	if err := h.st.SaveEntry(cur); err != nil {
		t.Fatal(err)
	}
	h.eng.Pause()
	h.check()
	if h.prov.count() != 1 || !h.eng.Status().Paused {
		t.Fatal("check ran while paused")
	}
	h.eng.Resume()
	h.eng.Check(ctx, false)
	if h.prov.count() != 2 || h.history("update")[0].Trigger != "manual" || h.entry(e.ID).ForceUpdate {
		t.Fatalf("manual update: %d", h.prov.count())
	}
}

func TestDNSVerify(t *testing.T) {
	h := newHarness(t, func(s *config.Settings) { s.DNSVerify = true })
	h.addEntry("home.example.com", "ipv4", nil)
	h.check()
	h.dnsAns.Store("203.0.113.99") // public DNS still has an old address
	for range dnsMismatchChecks {
		h.check()
	}
	if h.prov.count() != 1 {
		t.Fatal("refreshed too early")
	}
	h.check()
	if h.prov.count() != 2 {
		t.Fatal("stale DNS not refreshed")
	}
	h.dnsAns.Store("")
	h.check()
	if h.prov.count() != 2 {
		t.Fatal("matching DNS refreshed")
	}
}

func TestSecretsNotInHistoryOrEvents(t *testing.T) {
	h := newHarness(t, nil)
	h.addEntry("home.example.com", "ipv4", nil)
	h.prov.set(func(provider.Request) provider.Result {
		return provider.Result{Class: provider.ClassTransient, Code: "http_500", Message: "server said token=" + sentinel}
	})
	for range 4 {
		h.check()
		h.clk.add(time.Hour)
	}
	for _, it := range h.history("") {
		if strings.Contains(fmt.Sprint(it), sentinel) {
			t.Fatalf("secret in history: %+v", it)
		}
	}
	for _, s := range h.ev.text {
		if strings.Contains(s, sentinel) {
			t.Fatalf("secret in event: %s", s)
		}
	}
	dump, _ := h.st.RawDump()
	if strings.Contains(dump, sentinel) {
		t.Fatal("secret in the database in plain text")
	}
}

// A public DNS that always answers with another address (a provider's proxy) must not make the
// engine send the same address over and over: after dnsMaxRepeats it stops, says why, survives a
// restart, never reaches the daily limit, and a real change is still sent at once.
func TestDNSVerifyStopsRepeating(t *testing.T) {
	h := newHarness(t, func(s *config.Settings) { s.DNSVerify = true })
	e := h.addEntry("home.example.com", "ipv4", nil)
	h.check()
	h.dnsAns.Store("198.51.100.99") // what the proxy answers, always
	for range 24 * 12 {             // a day of checks every 5 minutes
		h.check()
		h.clk.add(5 * time.Minute)
	}
	if n := h.prov.count(); n != 1+dnsMaxRepeats {
		t.Fatalf("%d updates in a day, want %d", n, 1+dnsMaxRepeats)
	}
	if got := h.entry(e.ID); got.State != "ok" || !h.eng.DNSHeld()[e.ID] {
		t.Fatalf("state %q, held %v", got.State, h.eng.DNSHeld())
	}
	h.start() // a restart does not start the repeats again
	for range 24 {
		h.check()
		h.clk.add(5 * time.Minute)
	}
	if n := h.prov.count(); n != 1+dnsMaxRepeats || !h.eng.DNSHeld()[e.ID] {
		t.Fatalf("after a restart: %d updates, held %v", n, h.eng.DNSHeld())
	}
	h.setIP("203.0.113.20") // a real change goes out at once
	h.check()
	if n := h.prov.count(); n != 2+dnsMaxRepeats || h.prov.last().IPv4 != "203.0.113.20" {
		t.Fatalf("real change: %d updates, last %+v", n, h.prov.last())
	}
	h.dnsAns.Store("") // the DNS agrees again: no hold, no warning
	h.check()
	if len(h.eng.DNSHeld()) != 0 || h.entry(e.ID).State != "ok" {
		t.Fatalf("held after the DNS agreed: %v", h.eng.DNSHeld())
	}
}

// Entries that the daily limit stopped because of these repeats (before the fix) continue after
// the update, and their real changes are sent although the repeats fill the last 24 hours. An
// entry stopped by real changes stays stopped.
func TestReleaseRepeatBlocks(t *testing.T) {
	h := newHarness(t, func(s *config.Settings) { s.DNSVerify = true; s.MaxUpdatesPerDay = 48 })
	stuck := h.addEntry("home.example.com", "ipv4", nil)
	flapping := h.addEntry("vpn.example.com", "ipv4", nil)
	h.check()
	for _, en := range []*store.Entry{stuck, flapping} {
		for i := range 48 {
			old, new, trigger := "203.0.113.10", "203.0.113.10", "forced" // the old repeats
			if en == flapping {
				old, new, trigger = fmt.Sprintf("203.0.113.%d", 100+i), fmt.Sprintf("203.0.113.%d", 101+i), "change"
			}
			if err := h.st.AddHistory(&store.HistoryItem{At: h.ms() - int64(i)*60_000, Kind: "update", EntryID: en.ID,
				Hostname: en.Hostname, OldIP: old, NewIP: new, Trigger: trigger, Result: "ok", Code: "nochg"}); err != nil {
				t.Fatal(err)
			}
		}
		got := h.entry(en.ID)
		got.State, got.BlockReason, got.LastError = "blocked", "limit", "Zu viele Aktualisierungen in 24 Stunden – bitte Einstellungen prüfen."
		if saved, err := h.st.SaveEntryRuntime(got); err != nil || !saved {
			t.Fatal(err)
		}
	}
	n := h.prov.count()
	h.start() // the update
	if got := h.entry(stuck.ID); got.State != "pending" || got.BlockReason != "" || got.LastError != "" {
		t.Fatalf("stuck entry not released: %+v", got)
	}
	if got := h.entry(flapping.ID); got.State != "blocked" || got.BlockReason != "limit" {
		t.Fatalf("entry stopped by real changes released: %+v", got)
	}
	h.check()
	if got := h.entry(stuck.ID); got.State != "ok" || h.prov.count() != n {
		t.Fatalf("released entry: %+v, %d updates", got, h.prov.count()-n)
	}
	h.setIP("203.0.113.20")
	h.check()
	if got := h.entry(stuck.ID); got.State != "ok" || got.LastIPv4 != "203.0.113.20" || h.prov.count() != n+1 {
		t.Fatalf("real change after the release: %+v, %d updates", got, h.prov.count()-n)
	}
}

// When the database takes no writes (a full disk), a sent update must not be sent again on every
// check: the engine keeps the result and saves it once the database works again.
func TestUnwritableDatabase(t *testing.T) {
	h := newHarness(t, nil)
	e := h.addEntry("home.example.com", "ipv4", nil)
	h.check()
	if err := h.st.SetReadOnly(true); err != nil {
		t.Fatal(err)
	}
	h.setIP("203.0.113.20")
	for range 10 {
		h.check()
		h.clk.add(5 * time.Minute)
	}
	if n := h.prov.count(); n != 2 {
		t.Fatalf("%d updates with a read-only database, want 2", n)
	}
	if got := h.entry(e.ID); got.LastIPv4 != "203.0.113.10" {
		t.Fatalf("the database took a write: %+v", got)
	}
	if err := h.st.SetReadOnly(false); err != nil {
		t.Fatal(err)
	}
	h.check()
	if got := h.entry(e.ID); got.LastIPv4 != "203.0.113.20" || got.State != "ok" || h.prov.count() != 2 {
		t.Fatalf("after the database works again: %+v, %d updates", got, h.prov.count())
	}
	// An edit meanwhile wins over a kept result.
	if err := h.st.SetReadOnly(true); err != nil {
		t.Fatal(err)
	}
	h.setIP("203.0.113.30")
	h.check()
	if err := h.st.SetReadOnly(false); err != nil {
		t.Fatal(err)
	}
	got := h.entry(e.ID)
	got.Hostname, got.UpdatedAt = "nas.example.com", got.UpdatedAt+1 // as the API saves an edit
	if err := h.st.SaveEntry(got); err != nil {
		t.Fatal(err)
	}
	h.check()
	if n := h.prov.count(); n != 4 || h.prov.last().Hostname != "nas.example.com" {
		t.Fatalf("after an edit: %d updates, last %+v", n, h.prov.last())
	}
}

// A provider that takes the request's source address when the IPv4 is missing (DuckDNS) gets the
// published IPv4 while the current one is unknown (CGNAT, detection failed), and no request at
// all if there was never one: never the network operator's address.
func TestProviderNeedsIPv4(t *testing.T) {
	h := newHarness(t, func(s *config.Settings) { s.IPv6Sources = []string{"interface"} })
	h.prov.needsIPv4 = true
	if err := os.WriteFile(h.det.IfInet6Path, []byte("20010db8000000010000000000000010 02 40 00 80     eth0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := h.addEntry("home.example.com", "both", nil)
	h.check()
	if r := h.prov.last(); r.IPv4 != "203.0.113.10" || r.IPv6 != "2001:db8:0:1::10" {
		t.Fatalf("first update %+v", r)
	}
	h.setIP("100.64.0.7") // the router lost its public IPv4 (CGNAT)
	if err := os.WriteFile(h.det.IfInet6Path, []byte("20010db8000000020000000000000010 02 40 00 80     eth0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.check()
	if r := h.prov.last(); h.prov.count() != 2 || r.IPv4 != "203.0.113.10" || r.IPv6 != "2001:db8:0:2::10" {
		t.Fatalf("IPv6 change without IPv4: %d updates, last %+v", h.prov.count(), r)
	}
	if got := h.entry(e.ID); got.LastIPv4 != "203.0.113.10" || got.LastIPv6 != "2001:db8:0:2::10" {
		t.Fatalf("entry %+v", got)
	}
	fresh := h.addEntry("vpn.example.com", "both", nil) // never had an IPv4
	h.check()
	if h.prov.count() != 2 {
		t.Fatalf("request without any IPv4: %+v", h.prov.last())
	}
	if got := h.entry(fresh.ID); got.State != "pending" {
		t.Fatalf("waiting entry %+v", got)
	}
}
