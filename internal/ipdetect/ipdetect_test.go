package ipdetect

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"pk95dyndns/internal/fritzbox"
	"pk95dyndns/internal/netx"
)

var ctx = context.Background()

func serve(t *testing.T, body string, status int) string {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "test-ua" {
			t.Errorf("User-Agent %q", r.Header.Get("User-Agent"))
		}
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func detector(t *testing.T) *Detector {
	netx.AllowDocumentation = true
	t.Cleanup(func() { netx.AllowDocumentation = false })
	d := New("test-ua")
	d.HTTP6 = d.HTTP4 // the test servers listen on 127.0.0.1
	dir := t.TempDir()
	d.IfInet6Path = filepath.Join(dir, "if_inet6")
	d.RoutePath = filepath.Join(dir, "ipv6_route")
	return d
}

func TestIPv4Chain(t *testing.T) {
	d := detector(t)
	bad := serve(t, "<html>busy</html>", 200)
	down := serve(t, "", 503)
	good := serve(t, "203.0.113.10\n", 200)
	never := serve(t, "203.0.113.99", 200)
	res := d.IPv4(ctx, Config{Sources: []string{"http"}, Services: []string{bad, down, good, never}}, false)
	if res.Code != "ok" || res.Address != "203.0.113.10" || len(res.Sources) != 3 {
		t.Fatalf("%+v", res)
	}
	if res.Sources[0].Code != netx.ReasonInvalid || res.Sources[1].Code != "http_503" {
		t.Errorf("source codes %+v", res.Sources)
	}
	// all = diagnosis: every service is asked.
	if res := d.IPv4(ctx, Config{Sources: []string{"http"}, Services: []string{good, never}}, true); len(res.Sources) != 2 {
		t.Errorf("all: %+v", res.Sources)
	}
	trace := serve(t, "fl=1\nh=example.com\nip=203.0.113.11\nts=1\n", 200)
	if res := d.IPv4(ctx, Config{Sources: []string{"http"}, Services: []string{trace}}, false); res.Address != "203.0.113.11" {
		t.Errorf("trace: %+v", res)
	}
	private := serve(t, "192.168.1.2", 200)
	v6 := serve(t, "2001:db8::1", 200)
	if res := d.IPv4(ctx, Config{Sources: []string{"http"}, Services: []string{private, v6}}, false); res.Code != "failed" {
		t.Errorf("implausible answers accepted: %+v", res)
	}
}

func TestIPv4CGNAT(t *testing.T) {
	d := detector(t)
	cg := serve(t, "100.64.12.34", 200)
	res := d.IPv4(ctx, Config{Sources: []string{"http"}, Services: []string{cg}}, false)
	if res.Code != "cgnat" || res.CGNAT != "100.64.12.34" || res.Address != "" {
		t.Fatalf("%+v", res)
	}
}

func fritz(t *testing.T, ipv4, prefix string, plen int) *fritzbox.Client {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("SoapAction") == "urn:schemas-upnp-org:service:WANIPConnection:1#X_AVM_DE_GetIPv6Prefix" {
			fmt.Fprintf(w, "<NewIPv6Prefix>%s</NewIPv6Prefix><NewPrefixLength>%d</NewPrefixLength>", prefix, plen)
			return
		}
		fmt.Fprintf(w, "<NewExternalIPAddress>%s</NewExternalIPAddress>", ipv4)
	}))
	t.Cleanup(srv.Close)
	return fritzbox.New(srv.URL, "igd", "", "")
}

func TestFritzBoxCGNATWinsOverHTTP(t *testing.T) {
	d := detector(t)
	good := serve(t, "203.0.113.10", 200)
	// DS-Lite: the router sees a CGNAT address, so the HTTP answer is the carrier's.
	res := d.IPv4(ctx, Config{Sources: []string{"fritzbox", "http"}, Services: []string{good},
		Fritz: fritz(t, "100.64.0.5", "2001:db8::", 56)}, false)
	if res.Code != "cgnat" || res.Address != "" {
		t.Fatalf("%+v", res)
	}
	res = d.IPv4(ctx, Config{Sources: []string{"fritzbox", "http"}, Services: []string{good},
		Fritz: fritz(t, "203.0.113.30", "2001:db8::", 56)}, false)
	if res.Address != "203.0.113.30" || res.Source != "fritzbox" || len(res.Sources) != 1 {
		t.Fatalf("%+v", res)
	}
}

const ifInet6 = `fe800000000000000000000000000001 02 40 20 80     eth0
20010db8123456780000000000000010 02 40 00 80     eth0
`

func TestIPv6InterfaceAndFritzPrefix(t *testing.T) {
	d := detector(t)
	if err := os.WriteFile(d.IfInet6Path, []byte(ifInet6), 0o600); err != nil {
		t.Fatal(err)
	}
	res := d.IPv6(ctx, Config{Sources: []string{"interface", "http"}, Interface: "eth0"}, false)
	if res.Code != "ok" || res.Address != "2001:db8:1234:5678::10" || res.Prefix != "2001:db8:1234:5678::/64" ||
		res.Source != "interface:eth0" {
		t.Fatalf("interface: %+v", res)
	}
	// The FRITZ!Box delegates a /56; the LXC's /64 inside it is the LAN prefix.
	res = d.IPv6(ctx, Config{Sources: []string{"fritzbox", "http"}, Services: []string{serve(t, "2001:db8:1234:5678::10", 200)},
		Fritz: fritz(t, "203.0.113.30", "2001:db8:1234:5600::", 56)}, false)
	if res.Prefix != "2001:db8:1234:5678::/64" || res.PrefixSource != "fritzbox" || res.Address != "2001:db8:1234:5678::10" {
		t.Fatalf("fritz prefix: %+v", res)
	}
	// HTTP only: the host /64 is the prefix.
	if err := os.Remove(d.IfInet6Path); err != nil {
		t.Fatal(err)
	}
	res = d.IPv6(ctx, Config{Sources: []string{"interface", "http"}, Services: []string{serve(t, "2001:db8:aaaa:bbbb::7", 200)}}, false)
	if res.Address != "2001:db8:aaaa:bbbb::7" || res.Prefix != "2001:db8:aaaa:bbbb::/64" || res.Sources[0].Code != "no_address" {
		t.Fatalf("http only: %+v", res)
	}
	if res := d.IPv6(ctx, Config{Sources: []string{"interface"}}, false); res.Code != "failed" {
		t.Fatalf("nothing: %+v", res)
	}
}

func TestConfirm(t *testing.T) {
	d := detector(t)
	a := serve(t, "203.0.113.10", 200)
	b := serve(t, "203.0.113.10", 200)
	c := serve(t, "203.0.113.50", 200)
	down := serve(t, "", 500)
	cfg := Config{Services: []string{a, down, b}}
	if same, answered := d.Confirm(ctx, cfg, "ipv4", "203.0.113.10", serviceID(a)); !same || !answered {
		t.Errorf("confirm: %v %v", same, answered)
	}
	cfg = Config{Services: []string{a, c}}
	if same, answered := d.Confirm(ctx, cfg, "ipv4", "203.0.113.10", serviceID(a)); same || !answered {
		t.Errorf("disagree: %v %v", same, answered)
	}
	cfg = Config{Services: []string{a, down}}
	if _, answered := d.Confirm(ctx, cfg, "ipv4", "203.0.113.10", serviceID(a)); answered {
		t.Error("no second source, but answered")
	}
}

// A source's time is measured for every answer, not only for failures.
func TestSourceTime(t *testing.T) {
	d := detector(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(30 * time.Millisecond)
		fmt.Fprint(w, "203.0.113.10")
	}))
	t.Cleanup(srv.Close)
	res := d.IPv4(ctx, Config{Sources: []string{"http"}, Services: []string{srv.URL}}, true)
	if len(res.Sources) != 1 || res.Sources[0].Code != "ok" || res.Sources[0].MS < 30 {
		t.Fatalf("sources %+v", res.Sources)
	}
}

// The detector hands the preferred lifetimes to the choice of the interface address.
func TestIPv6RenewedPrefix(t *testing.T) {
	d := detector(t)
	if err := os.WriteFile(d.IfInet6Path, []byte("20010db8000000010000000000000010 02 40 00 00     eth0\n"+
		"20010db8000000020000000000000010 02 40 00 00     eth0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.Lifetimes = func() map[netip.Addr]uint32 {
		return map[netip.Addr]uint32{netip.MustParseAddr("2001:db8:0:1::10"): 600, netip.MustParseAddr("2001:db8:0:2::10"): 14400}
	}
	res := d.IPv6(ctx, Config{Sources: []string{"interface"}, Interface: "eth0"}, false)
	if res.Address != "2001:db8:0:2::10" || res.Prefix != "2001:db8:0:2::/64" {
		t.Fatalf("%+v", res)
	}
}
