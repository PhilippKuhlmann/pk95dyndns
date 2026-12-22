// Package ipdetect finds the public IPv4 address, the IPv6 host address and the IPv6 prefix
// through a chain of sources (docs/design.md §4).
package ipdetect

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"pk95dyndns/internal/fritzbox"
	"pk95dyndns/internal/netx"
)

// Per-check limits.
const (
	sourceTimeout = 5 * time.Second
	maxAttempts   = 3
)

// SourceResult is what one source delivered.
type SourceResult struct {
	ID      string `json:"id"`
	Address string `json:"address"`
	Code    string `json:"code"`
	MS      int64  `json:"ms"`
}

// Result of one family.
type Result struct {
	Address      string // IPv4, or the IPv6 host address
	Prefix       string // IPv6 only: the LAN /64
	Source       string
	PrefixSource string
	Sources      []SourceResult
	Code         string // ok | cgnat | failed
	CGNAT        string // the CGNAT address, if one was seen
}

// Config selects the sources of one family.
type Config struct {
	Sources   []string // ordered: http, fritzbox, interface
	Services  []string
	Interface string           // IPv6: "" = the interface of the default route
	Fritz     *fritzbox.Client // nil when no FRITZ!Box source is configured
}

// Detector runs the sources.
type Detector struct {
	HTTP4, HTTP6 *http.Client
	UserAgent    string
	IfInet6Path  string
	RoutePath    string
	Lifetimes    func() map[netip.Addr]uint32 // preferred lifetimes of the addresses; nil = unknown
}

// New returns a Detector whose HTTP clients use only IPv4 or only IPv6.
func New(userAgent string) *Detector {
	return &Detector{
		HTTP4:       familyClient("tcp4"),
		HTTP6:       familyClient("tcp6"),
		UserAgent:   userAgent,
		IfInet6Path: "/proc/net/if_inet6",
		RoutePath:   "/proc/net/ipv6_route",
		Lifetimes:   netx.PreferredLifetimes,
	}
}

func familyClient(network string) *http.Client {
	d := &net.Dialer{Timeout: sourceTimeout}
	return &http.Client{
		Timeout: sourceTimeout,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return d.DialContext(ctx, network, addr)
			},
			TLSHandshakeTimeout: sourceTimeout,
			ForceAttemptHTTP2:   true,
			MaxIdleConns:        4,
			IdleConnTimeout:     30 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// IPv4 detects the public IPv4 address. all: ask every source (diagnosis) instead of stopping
// at the first plausible answer.
func (d *Detector) IPv4(ctx context.Context, cfg Config, all bool) Result {
	res := Result{}
	attempts := 0
	for _, src := range cfg.Sources {
		switch src {
		case "http":
			for _, svc := range cfg.Services {
				if !all && (res.Address != "" || attempts >= maxAttempts) {
					break
				}
				attempts++
				r := d.fetch(ctx, d.HTTP4, svc, "ipv4")
				res.add(r)
			}
		case "fritzbox":
			if cfg.Fritz == nil || (!all && res.Address != "") {
				continue
			}
			start := time.Now()
			r := SourceResult{ID: "fritzbox"}
			ip, err := cfg.Fritz.ExternalIPv4(ctx)
			r.MS = time.Since(start).Milliseconds()
			if err != nil {
				r.Code = fritzCode(err)
			} else {
				r.Address = ip.String()
				r.Code = netx.CheckPublic(ip, "ipv4")
			}
			res.add(r)
			// The router knows best: behind CGNAT/DS-Lite the HTTP services would only see the
			// carrier's shared address.
			if r.Code == netx.ReasonCGNAT && !all {
				res.Address, res.Source = "", ""
				res.finish()
				return res
			}
		}
	}
	res.finish()
	return res
}

// IPv6 detects the IPv6 host address and the LAN prefix.
func (d *Detector) IPv6(ctx context.Context, cfg Config, all bool) Result {
	res := Result{}
	attempts := 0
	done := func() bool { return !all && res.Address != "" && res.Prefix != "" }
	for _, src := range cfg.Sources {
		if done() {
			break
		}
		switch src {
		case "interface":
			iface := cfg.Interface
			if iface == "" {
				iface = netx.DefaultRouteV6Interface(d.RoutePath)
			}
			r := SourceResult{ID: "interface:" + iface}
			addrs, err := netx.ReadIfInet6(d.IfInet6Path)
			if err != nil {
				r.Code = "no_address"
				res.Sources = append(res.Sources, r)
				continue
			}
			if d.Lifetimes != nil {
				lt := d.Lifetimes()
				for i := range addrs {
					addrs[i].Preferred = lt[addrs[i].Addr]
				}
			}
			a, ok := netx.PickStable(addrs, iface)
			if !ok {
				r.Code = "no_address"
				res.Sources = append(res.Sources, r)
				continue
			}
			r.Address, r.Code = a.Addr.String(), netx.ReasonOK
			res.Sources = append(res.Sources, r)
			if res.Address == "" {
				res.Address, res.Source = r.Address, r.ID
			}
			if res.Prefix == "" {
				bits := min(a.PrefixLen, 64)
				p, _ := a.Addr.Prefix(bits)
				res.Prefix, res.PrefixSource = p.String(), r.ID
			}
		case "http":
			for _, svc := range cfg.Services {
				if (!all && res.Address != "") || (!all && attempts >= maxAttempts) {
					break
				}
				attempts++
				r := d.fetch(ctx, d.HTTP6, svc, "ipv6")
				res.add(r)
			}
		case "fritzbox":
			if cfg.Fritz == nil || (!all && res.Prefix != "") {
				continue
			}
			start := time.Now()
			r := SourceResult{ID: "fritzbox"}
			p, err := cfg.Fritz.IPv6Prefix(ctx)
			r.MS = time.Since(start).Milliseconds()
			if err != nil {
				r.Code = fritzCode(err)
				res.Sources = append(res.Sources, r)
				continue
			}
			r.Address, r.Code = p.String(), netx.ReasonOK
			res.Sources = append(res.Sources, r)
			if res.Prefix == "" {
				res.Prefix, res.PrefixSource = d.lanPrefix(p, cfg.Interface).String(), "fritzbox"
			}
		}
	}
	// HTTP alone gives no prefix: the host's /64 is the LAN prefix.
	if res.Prefix == "" && res.Address != "" {
		if a, err := netip.ParseAddr(res.Address); err == nil {
			res.Prefix, res.PrefixSource = netx.Prefix64(a).String(), res.Source
		}
	}
	if res.Address != "" || res.Prefix != "" {
		res.Code = "ok"
	} else {
		res.Code = "failed"
	}
	return res
}

// lanPrefix picks the /64 of the delegated prefix the LXC lives in (a FRITZ!Box hands out one
// /64 of its /56), or the first /64 of the delegation.
func (d *Detector) lanPrefix(delegated netip.Prefix, iface string) netip.Prefix {
	if addrs, err := netx.ReadIfInet6(d.IfInet6Path); err == nil {
		for _, a := range addrs {
			if a.Usable && (iface == "" || a.Interface == iface) && delegated.Contains(a.Addr) {
				return netx.Prefix64(a.Addr)
			}
		}
	}
	p, _ := delegated.Addr().Prefix(64)
	return p
}

// Confirm asks the HTTP services other than exclude for the family's address. It returns
// whether a second source reported the same address, and whether any source answered at all.
func (d *Detector) Confirm(ctx context.Context, cfg Config, family, address, exclude string) (same, answered bool) {
	client := d.HTTP4
	if family == "ipv6" {
		client = d.HTTP6
	}
	tried := 0
	for _, svc := range cfg.Services {
		if serviceID(svc) == exclude {
			continue
		}
		if tried >= maxAttempts {
			break
		}
		tried++
		r := d.fetch(ctx, client, svc, family)
		if r.Code == netx.ReasonOK {
			return r.Address == address, true
		}
	}
	return false, false
}

func (r *Result) add(s SourceResult) {
	r.Sources = append(r.Sources, s)
	if s.Code == netx.ReasonOK && r.Address == "" {
		r.Address, r.Source = s.Address, s.ID
	}
	if s.Code == netx.ReasonCGNAT && r.CGNAT == "" {
		r.CGNAT = s.Address
	}
}

func (r *Result) finish() {
	switch {
	case r.Address != "":
		r.Code = "ok"
	case r.CGNAT != "":
		r.Code = "cgnat"
	default:
		r.Code = "failed"
	}
}

func serviceID(svc string) string {
	if u, err := url.Parse(svc); err == nil && u.Host != "" {
		return "http:" + u.Host
	}
	return "http:" + svc
}

func fritzCode(err error) string {
	if errors.Is(err, fritzbox.ErrUnauthorized) {
		return "badauth"
	}
	if errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "Timeout") {
		return "timeout"
	}
	return "no_address"
}

// fetch asks one HTTP service. The body must be a single address, or Cloudflare's trace format.
func (d *Detector) fetch(ctx context.Context, client *http.Client, svc, family string) (r SourceResult) {
	r = SourceResult{ID: serviceID(svc)}
	start := time.Now()
	defer func() { r.MS = time.Since(start).Milliseconds() }() // named result: also for the returned r
	ctx, cancel := context.WithTimeout(ctx, sourceTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, svc, nil)
	if err != nil {
		r.Code = netx.ReasonInvalid
		return r
	}
	req.Header.Set("User-Agent", d.UserAgent)
	req.Header.Set("Accept", "text/plain")
	resp, err := client.Do(req)
	if err != nil {
		var ne net.Error
		if (errors.As(err, &ne) && ne.Timeout()) || errors.Is(err, context.DeadlineExceeded) {
			r.Code = "timeout"
		} else {
			r.Code = "network"
		}
		r.MS = time.Since(start).Milliseconds()
		return r
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		r.Code = "http_" + strconv.Itoa(resp.StatusCode)
		return r
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	text := strings.TrimSpace(string(body))
	if strings.Contains(text, "ip=") { // Cloudflare /cdn-cgi/trace
		for _, line := range strings.Split(text, "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "ip="); ok {
				text = v
				break
			}
		}
	}
	if len(text) > 64 || strings.ContainsAny(text, " \t\n<") {
		r.Code = netx.ReasonInvalid
		return r
	}
	a, err := netip.ParseAddr(text)
	if err != nil {
		r.Code = netx.ReasonInvalid
		return r
	}
	r.Address = a.String()
	r.Code = netx.CheckPublic(a, family)
	return r
}
