// Package demo is the demo mode (PK95_DEMO=1, ui-kit/README.md → Demo mode in PK95 Core
// v1.39.0): the app touches nothing outside itself. The real engine, API and interface run
// against fakes: an in-process "internet" that answers the IP services and the FRITZ!Box with the
// demo's addresses, /proc files for the network interface, providers that answer without a
// request and a DNS that knows the published addresses. Every other outgoing connection is
// refused by the Guard, and every request that would change data by ReadOnly. The data are the ones of Core's demo (app/Demo/Apps/DyndnsDemo.php).
package demo

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"pk95dyndns/internal/provider"
	"pk95dyndns/internal/store"
)

// The demo login (shown on the login page).
const (
	User     = "demo"
	Password = "pk95-demo-2026"
)

// The office line of Muster GmbH, as in Core's demo.
const (
	IPv4      = "198.51.100.24"
	IPv6      = "2001:db8:4711:10:be24:11ff:fe4a:1c05" // the PK95 LXC (MAC bc:24:11:4a:1c:05)
	Prefix64  = "2001:db8:4711:10::/64"
	Delegated = "2001:db8:4711::/48" // what the FRITZ!Box gets
	tempIPv6  = "2001:db8:4711:10:5d1e:83a0:2b7c:91f4"
	Interface = "eth0"
)

// ErrRefused is the answer to every real outgoing connection in demo mode.
var ErrRefused = errors.New("demo mode: no outgoing connections")

// Guard refuses every outgoing connection and remembers the attempts (for the log and tests).
type Guard struct {
	mu       sync.Mutex
	attempts []string
}

// DialContext refuses.
func (g *Guard) DialContext(_ context.Context, network, addr string) (net.Conn, error) {
	g.mu.Lock()
	g.attempts = append(g.attempts, network+" "+addr)
	g.mu.Unlock()
	slog.Warn("demo: outgoing connection refused", "network", network, "addr", addr)
	return nil, ErrRefused
}

// Attempts returns the refused connections so far.
func (g *Guard) Attempts() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.attempts...)
}

// Transport is an HTTP transport that can reach nothing.
func (g *Guard) Transport() *http.Transport {
	return &http.Transport{Proxy: nil, DialContext: g.DialContext}
}

// Install makes the process-wide defaults (http.DefaultTransport, net.DefaultResolver) refuse
// too, for anything that does not get its own client.
func (g *Guard) Install() {
	http.DefaultTransport = g.Transport()
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: g.DialContext}
}

// Internet answers the requests of the IP detection like the real services do: the IP services
// with the demo's address of their family, the FRITZ!Box with its WAN address and delegated
// prefix. It never opens a connection.
type Internet struct {
	Family string // ipv4 | ipv6 | fritzbox
}

// RoundTrip answers after a short, realistic delay.
func (t Internet) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(req.Body, 64<<10))
		req.Body.Close()
	}
	lo, hi := 60, 200
	if t.Family == "fritzbox" {
		lo, hi = 15, 45
	}
	select {
	case <-time.After(time.Duration(lo+rand.IntN(hi-lo)) * time.Millisecond):
	case <-req.Context().Done():
		return nil, req.Context().Err()
	}
	body, ctype := "", "text/plain"
	switch t.Family {
	case "ipv4", "ipv6":
		ip := IPv4
		if t.Family == "ipv6" {
			ip = IPv6
		}
		body = ip + "\n"
		if strings.HasSuffix(req.URL.Path, "/cdn-cgi/trace") {
			body = "fl=demo\nh=" + req.URL.Host + "\nip=" + ip + "\nvisit_scheme=https\n"
		}
	case "fritzbox":
		ctype = `text/xml; charset="utf-8"`
		action := req.Header.Get("SoapAction")
		name := action[strings.LastIndex(action, "#")+1:]
		inner := ""
		switch name {
		case "GetExternalIPAddress":
			inner = "<NewExternalIPAddress>" + IPv4 + "</NewExternalIPAddress>"
		case "X_AVM_DE_GetIPv6Prefix":
			p := netip.MustParsePrefix(Delegated)
			inner = "<NewIPv6Prefix>" + p.Addr().String() + "</NewIPv6Prefix><NewPrefixLength>48</NewPrefixLength>" +
				"<NewValidLifetime>86400</NewValidLifetime><NewPreferedLifetime>14400</NewPreferedLifetime>"
		default:
			return answer(req, http.StatusInternalServerError, ctype, ""), nil
		}
		body = `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" ` +
			`s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:` + name + `Response>` + inner +
			`</u:` + name + `Response></s:Body></s:Envelope>`
	}
	return answer(req, http.StatusOK, ctype, body), nil
}

func answer(req *http.Request, status int, ctype, body string) *http.Response {
	return &http.Response{
		StatusCode: status, Status: http.StatusText(status), Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{"Content-Type": {ctype}}, Body: io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)), Request: req,
	}
}

// WriteProc writes the network namespace of the PK95 LXC into dir: if_inet6 (the stable address,
// a temporary one, link-local, loopback) and ipv6_route (the default route over eth0). The paths
// go to the detector's IfInet6Path and RoutePath.
func WriteProc(dir string) (ifInet6, route string, err error) {
	hexAddr := func(s string) string {
		b := netip.MustParseAddr(s).As16()
		const digits = "0123456789abcdef"
		out := make([]byte, 32)
		for i, c := range b {
			out[2*i], out[2*i+1] = digits[c>>4], digits[c&15]
		}
		return string(out)
	}
	inet6 := strings.Join([]string{
		hexAddr(IPv6) + " 02 40 00 00     eth0",
		hexAddr(tempIPv6) + " 02 40 00 01     eth0",
		hexAddr("fe80::be24:11ff:fe4a:1c05") + " 02 40 20 80     eth0",
		hexAddr("::1") + " 01 80 10 80       lo",
	}, "\n") + "\n"
	zero := strings.Repeat("0", 32)
	routes := zero + " 00 " + zero + " 00 " + hexAddr("fe80::1") + " 00000400 00000001 00000000 00000003     eth0\n" +
		hexAddr("2001:db8:4711:10::") + " 40 " + zero + " 00 " + zero + " 00000100 00000001 00000000 00000001     eth0\n"
	ifInet6, route = filepath.Join(dir, "if_inet6"), filepath.Join(dir, "ipv6_route")
	if err := os.WriteFile(ifInet6, []byte(inet6), 0o600); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(route, []byte(routes), 0o600); err != nil {
		return "", "", err
	}
	return ifInet6, route, nil
}

// Resolver is the DNS of the demo: a name has the addresses that were last published for it.
func Resolver(st *store.Store) func(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return func(_ context.Context, network, host string) ([]netip.Addr, error) {
		entries, err := st.Entries(store.EntryFilter{})
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if !strings.EqualFold(e.Hostname, host) {
				continue
			}
			ip := e.LastIPv4
			if network == "ip6" {
				ip = e.LastIPv6
			}
			if a, err := netip.ParseAddr(ip); err == nil {
				return []netip.Addr{a}, nil
			}
			break
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
}

// Providers wraps every provider: same description and fields, but updates and tests are
// answered in the app (an update succeeds; the provider "already had" an unchanged address).
func Providers(real []provider.Provider) []provider.Provider {
	out := make([]provider.Provider, len(real))
	for i, p := range real {
		out[i] = fakeProvider{info: p.Info()}
	}
	return out
}

type fakeProvider struct{ info provider.Info }

func (f fakeProvider) Info() provider.Info { return f.info }

func (f fakeProvider) Update(ctx context.Context, _ *provider.Client, r provider.Request) provider.Result {
	select {
	case <-time.After(time.Duration(160+rand.IntN(760)) * time.Millisecond):
	case <-ctx.Done():
		return provider.Result{Class: provider.ClassTransient, Code: "timeout", Message: provider.Message("timeout")}
	}
	return provider.Result{Class: provider.ClassOK, Code: "good", Message: "Aktualisiert."}
}

func (f fakeProvider) Test(_ context.Context, _ *provider.Client, _ provider.Request) provider.TestResult {
	if !f.info.CanTest {
		return provider.TestResult{Message: "Dieser Anbieter kann Zugangsdaten nur mit einer Aktualisierung prüfen."}
	}
	ok := true
	msg := "Zugangsdaten gültig."
	if f.info.ID == "cloudflare" {
		msg = "Token gültig, 1 Zone sichtbar (muster.example)."
	}
	return provider.TestResult{OK: &ok, Message: msg}
}
