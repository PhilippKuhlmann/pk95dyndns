// Package netx holds address checks and IPv6 helpers: plausibility of public addresses,
// the /proc/net/if_inet6 parser and the composition of prefix + interface ID.
package netx

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
)

// Reason codes for rejected addresses (also used as source codes in the API).
const (
	ReasonOK          = "ok"
	ReasonInvalid     = "invalid"
	ReasonWrongFamily = "wrong_family"
	ReasonPrivate     = "private"
	ReasonCGNAT       = "cgnat"
)

var (
	cgnat = netip.MustParsePrefix("100.64.0.0/10")

	// Not reachable from the internet or not meant for hosts.
	notPublic = mustPrefixes(
		"0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "100::/64", "fc00::/7", "fe80::/10", "ff00::/8",
	)

	// Documentation ranges (RFC 5737, RFC 3849). Rejected in production, allowed in tests.
	documentation = mustPrefixes("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)

// AllowDocumentation lets the documentation ranges pass the check. Tests only.
var AllowDocumentation = false

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// CheckPublic reports whether a is a usable public address of the family ("ipv4" or "ipv6").
// It returns ReasonOK or the reason for the rejection.
func CheckPublic(a netip.Addr, family string) string {
	if !a.IsValid() {
		return ReasonInvalid
	}
	if a.Is4In6() {
		return ReasonWrongFamily
	}
	if (family == "ipv4") != a.Is4() {
		return ReasonWrongFamily
	}
	a = a.WithZone("")
	if a.Is4() && cgnat.Contains(a) {
		return ReasonCGNAT
	}
	for _, p := range notPublic {
		if p.Contains(a) {
			return ReasonPrivate
		}
	}
	if !AllowDocumentation {
		for _, p := range documentation {
			if p.Contains(a) {
				return ReasonPrivate
			}
		}
	}
	if !a.IsGlobalUnicast() {
		return ReasonPrivate
	}
	return ReasonOK
}

// IsPrivateHost reports whether a host (IP or name) points into the LAN: a private, loopback
// or link-local address, or a name without dots / ending in .box, .lan, .local, .home.arpa,
// .internal. Used to allow plain http:// only inside the LAN.
func IsPrivateHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		a = a.Unmap()
		return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast()
	}
	if !strings.Contains(host, ".") {
		return true
	}
	for _, suffix := range []string{".box", ".lan", ".local", ".home.arpa", ".internal"} {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

// Flags of /proc/net/if_inet6 (linux/if_addr.h).
const (
	flagTemporary  = 0x01
	flagDADFailed  = 0x08
	flagDeprecated = 0x20
	flagTentative  = 0x40
	flagPermanent  = 0x80
)

// IfAddr is one IPv6 address of an interface.
type IfAddr struct {
	Interface string
	Addr      netip.Addr
	PrefixLen int
	Flags     []string
	Usable    bool
	Preferred uint32 // remaining preferred lifetime in seconds (PreferredLifetimes); 0 = unknown
	raw       int
}

// lifetimeSlack: preferred lifetimes closer than this count as equal. A router renews its prefixes
// at least every 30 minutes (MaxRtrAdvInterval); a prefix it no longer announces (an old one after a
// router crash, which no withdrawal reached) falls further behind with every minute.
const lifetimeSlack = 30 * 60

// ParseIfInet6 parses the content of /proc/net/if_inet6.
func ParseIfInet6(r io.Reader) ([]IfAddr, error) {
	var out []IfAddr
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 6 || len(f[0]) != 32 {
			continue
		}
		raw, err := hex.DecodeString(f[0])
		if err != nil {
			continue
		}
		addr := netip.AddrFrom16([16]byte(raw))
		plen, err1 := strconv.ParseInt(f[2], 16, 32)
		flags, err2 := strconv.ParseInt(f[4], 16, 32)
		if err1 != nil || err2 != nil {
			continue
		}
		a := IfAddr{Interface: f[5], Addr: addr, PrefixLen: int(plen), raw: int(flags)}
		a.Flags = flagNames(int(flags), addr)
		a.Usable = usable(a)
		out = append(out, a)
	}
	return out, sc.Err()
}

func flagNames(f int, a netip.Addr) []string {
	var out []string
	switch {
	case f&flagTemporary != 0:
		out = append(out, "temporary")
	case isEUI64(a):
		out = append(out, "eui64")
	default:
		out = append(out, "stable")
	}
	if f&flagDeprecated != 0 {
		out = append(out, "deprecated")
	}
	if f&flagTentative != 0 {
		out = append(out, "tentative")
	}
	if f&flagDADFailed != 0 {
		out = append(out, "dadfailed")
	}
	if f&flagPermanent != 0 {
		out = append(out, "static")
	}
	return out
}

// isEUI64 detects interface IDs derived from a MAC (ff:fe in the middle).
func isEUI64(a netip.Addr) bool {
	b := a.As16()
	return b[11] == 0xff && b[12] == 0xfe
}

func usable(a IfAddr) bool {
	if a.raw&(flagTemporary|flagDeprecated|flagTentative|flagDADFailed) != 0 {
		return false
	}
	return CheckPublic(a.Addr, "ipv6") == ReasonOK
}

// ReadIfInet6 reads the addresses of the current network namespace.
func ReadIfInet6(path string) ([]IfAddr, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseIfInet6(f)
}

// PickStable returns the best usable address of iface (all interfaces if iface is empty):
// static before EUI-64 before stable-privacy; among those the ones still renewed (a preferred
// lifetime not clearly shorter than the longest), then the lowest address for a stable choice.
func PickStable(addrs []IfAddr, iface string) (IfAddr, bool) {
	var c []IfAddr
	for _, a := range addrs {
		if a.Usable && (iface == "" || a.Interface == iface) {
			c = append(c, a)
		}
	}
	if len(c) == 0 {
		return IfAddr{}, false
	}
	rank := func(a IfAddr) int {
		switch {
		case a.raw&flagPermanent != 0:
			return 0
		case isEUI64(a.Addr):
			return 1
		default:
			return 2
		}
	}
	sort.SliceStable(c, func(i, j int) bool {
		if ri, rj := rank(c[i]), rank(c[j]); ri != rj {
			return ri < rj
		}
		return c[i].Addr.Less(c[j].Addr)
	})
	best := rank(c[0])
	var longest uint32
	for _, a := range c {
		if rank(a) == best {
			longest = max(longest, a.Preferred)
		}
	}
	for _, a := range c { // sorted: the first one of the best rank that is still renewed
		if rank(a) == best && uint64(a.Preferred)+lifetimeSlack >= uint64(longest) {
			return a, true
		}
	}
	return c[0], true
}

// DefaultRouteV6Interface returns the interface of the IPv6 default route from
// /proc/net/ipv6_route (destination ::/0), or "" if there is none.
func DefaultRouteV6Interface(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	return ParseDefaultRouteV6(f)
}

// ParseDefaultRouteV6 parses /proc/net/ipv6_route content.
func ParseDefaultRouteV6(r io.Reader) string {
	sc := bufio.NewScanner(r)
	best, bestMetric := "", int64(-1)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 10 {
			continue
		}
		if f[0] != strings.Repeat("0", 32) || f[1] != "00" || f[9] == "lo" {
			continue
		}
		metric, err := strconv.ParseInt(f[5], 16, 64)
		if err != nil {
			continue
		}
		if bestMetric < 0 || metric < bestMetric {
			best, bestMetric = f[9], metric
		}
	}
	return best
}

// ParseIID parses an interface ID written as an IPv6 address whose upper 64 bits are zero
// ("::211:32ff:fe12:3456"). "::" is not an IID.
func ParseIID(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("invalid IID")
	}
	b := a.As16()
	for _, x := range b[:8] {
		if x != 0 {
			return netip.Addr{}, fmt.Errorf("IID has bits in the prefix part")
		}
	}
	if a == netip.IPv6Unspecified() {
		return netip.Addr{}, fmt.Errorf("IID is zero")
	}
	return a, nil
}

// Combine returns the upper 64 bits of prefix joined with the lower 64 bits of iid.
// The prefix must be /64 or shorter.
func Combine(prefix netip.Prefix, iid netip.Addr) (netip.Addr, error) {
	if !prefix.IsValid() || !prefix.Addr().Is6() || prefix.Bits() > 64 {
		return netip.Addr{}, fmt.Errorf("prefix must be IPv6 /64 or shorter")
	}
	p := prefix.Masked().Addr().As16()
	i := iid.As16()
	var out [16]byte
	copy(out[:8], p[:8])
	copy(out[8:], i[8:])
	return netip.AddrFrom16(out), nil
}

// Prefix64 returns the /64 of an address.
func Prefix64(a netip.Addr) netip.Prefix {
	p, _ := a.Prefix(64)
	return p
}
