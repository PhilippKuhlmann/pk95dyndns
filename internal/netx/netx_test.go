package netx

import (
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestCheckPublic(t *testing.T) {
	cases := []struct {
		ip, fam, want string
		doc           bool
	}{
		{"8.8.8.8", "ipv4", ReasonOK, false},
		{"192.168.1.10", "ipv4", ReasonPrivate, false},
		{"10.1.2.3", "ipv4", ReasonPrivate, false},
		{"100.64.1.2", "ipv4", ReasonCGNAT, false},
		{"127.0.0.1", "ipv4", ReasonPrivate, false},
		{"169.254.1.1", "ipv4", ReasonPrivate, false},
		{"198.18.0.1", "ipv4", ReasonPrivate, false},
		{"224.0.0.1", "ipv4", ReasonPrivate, false},
		{"203.0.113.10", "ipv4", ReasonPrivate, false}, // documentation range in production
		{"203.0.113.10", "ipv4", ReasonOK, true},
		{"2001:db8::1", "ipv6", ReasonPrivate, false},
		{"2001:db8::1", "ipv6", ReasonOK, true},
		{"2606:4700::1", "ipv6", ReasonOK, false},
		{"fd00::1", "ipv6", ReasonPrivate, false},
		{"fe80::1", "ipv6", ReasonPrivate, false},
		{"::1", "ipv6", ReasonPrivate, false},
		{"::ffff:8.8.8.8", "ipv4", ReasonWrongFamily, false},
		{"8.8.8.8", "ipv6", ReasonWrongFamily, false},
		{"2606:4700::1", "ipv4", ReasonWrongFamily, false},
	}
	for _, c := range cases {
		AllowDocumentation = c.doc
		a := netip.MustParseAddr(c.ip)
		if got := CheckPublic(a, c.fam); got != c.want {
			t.Errorf("CheckPublic(%s,%s,doc=%v) = %s, want %s", c.ip, c.fam, c.doc, got, c.want)
		}
	}
	AllowDocumentation = false
	if CheckPublic(netip.Addr{}, "ipv4") != ReasonInvalid {
		t.Error("zero addr")
	}
}

func TestIsPrivateHost(t *testing.T) {
	for host, want := range map[string]bool{
		"fritz.box": true, "192.168.178.1": true, "10.0.0.1": true, "[fd00::1]": true, "router": true,
		"nas.lan": true, "dyndns.example.com": false, "8.8.8.8": false,
	} {
		if IsPrivateHost(host) != want {
			t.Errorf("IsPrivateHost(%q) != %v", host, want)
		}
	}
}

const ifInet6 = `00000000000000000000000000000001 01 80 10 80       lo
fe800000000000000000000000000001 02 40 20 80     eth0
fd000000000000000000000000000001 02 40 00 80     eth0
20010db8123456009d3a1c2b4e5f6a7b 02 40 00 01     eth0
20010db812345600be2411fffe000001 02 40 00 00     eth0
20010db8123456000000000000000099 02 40 00 20     eth0
20010db8abcd00000000000000000005 03 40 00 80     eth1
`

func TestParseIfInet6AndPick(t *testing.T) {
	AllowDocumentation = true
	defer func() { AllowDocumentation = false }()
	addrs, err := ParseIfInet6(strings.NewReader(ifInet6))
	if err != nil || len(addrs) != 7 {
		t.Fatalf("parse: %d %v", len(addrs), err)
	}
	usable := map[string]bool{}
	for _, a := range addrs {
		usable[a.Addr.String()] = a.Usable
	}
	for addr, want := range map[string]bool{
		"::1": false, "fe80::1": false, "fd00::1": false,
		"2001:db8:1234:5600:9d3a:1c2b:4e5f:6a7b": false, // temporary
		"2001:db8:1234:5600:be24:11ff:fe00:1":    true,  // EUI-64
		"2001:db8:1234:5600::99":                 false, // deprecated
		"2001:db8:abcd::5":                       true,
	} {
		if usable[addr] != want {
			t.Errorf("usable[%s] = %v, want %v", addr, usable[addr], want)
		}
	}
	a, ok := PickStable(addrs, "eth0")
	if !ok || a.Addr.String() != "2001:db8:1234:5600:be24:11ff:fe00:1" || a.PrefixLen != 64 {
		t.Fatalf("PickStable eth0 = %v %v", a.Addr, ok)
	}
	if !slices.Contains(a.Flags, "eui64") {
		t.Errorf("flags %v", a.Flags)
	}
	// Static addresses win over EUI-64 when no interface is given.
	if a, _ := PickStable(addrs, ""); a.Addr.String() != "2001:db8:abcd::5" {
		t.Errorf("PickStable all = %v", a.Addr)
	}
	if _, ok := PickStable(addrs, "eth9"); ok {
		t.Error("unknown interface picked")
	}
}

func TestDefaultRouteV6(t *testing.T) {
	routes := `20010db8123456000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00450003 eth1
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000200 00000001 00000000 00450003 eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo
`
	if got := ParseDefaultRouteV6(strings.NewReader(routes)); got != "eth0" {
		t.Errorf("default route iface = %q", got)
	}
}

func TestIIDAndCombine(t *testing.T) {
	iid, err := ParseIID("::211:32ff:fe12:3456")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"::", "2001:db8::1", "192.0.2.4", "zzz", "fe80::1%eth0"} {
		if _, err := ParseIID(bad); err == nil {
			t.Errorf("ParseIID(%q) accepted", bad)
		}
	}
	got, err := Combine(netip.MustParsePrefix("2001:db8:1234:5600::/64"), iid)
	if err != nil || got.String() != "2001:db8:1234:5600:211:32ff:fe12:3456" {
		t.Fatalf("Combine = %v %v", got, err)
	}
	got, _ = Combine(netip.MustParsePrefix("2001:db8:1234:5600::/56"), iid)
	if got.String() != "2001:db8:1234:5600:211:32ff:fe12:3456" {
		t.Errorf("Combine /56 = %v", got)
	}
	if _, err := Combine(netip.MustParsePrefix("2001:db8::/80"), iid); err == nil {
		t.Error("/80 accepted")
	}
	if Prefix64(netip.MustParseAddr("2001:db8:1:2:3:4:5:6")).String() != "2001:db8:1:2::/64" {
		t.Error("Prefix64")
	}
}

// After a router crash the old prefix is not withdrawn: its address stays usable with a preferred
// lifetime that runs down, next to the address of the new prefix. The renewed one is picked.
func TestPickStablePrefersRenewedPrefix(t *testing.T) {
	AllowDocumentation = true
	defer func() { AllowDocumentation = false }()
	addrs, err := ParseIfInet6(strings.NewReader(
		"20010db8000000010000000000000010 02 40 00 00     eth0\n" + // old prefix, the lower address
			"20010db8000000020000000000000010 02 40 00 00     eth0\n"))
	if err != nil || len(addrs) != 2 {
		t.Fatal(addrs, err)
	}
	pick := func(oldLeft, newLeft uint32) string {
		addrs[0].Preferred, addrs[1].Preferred = oldLeft, newLeft
		a, _ := PickStable(addrs, "eth0")
		return a.Addr.String()
	}
	if got := pick(0, 0); got != "2001:db8:0:1::10" {
		t.Errorf("lifetimes unknown: %s (as before: the lowest)", got)
	}
	if got := pick(2*3600, 14400); got != "2001:db8:0:2::10" {
		t.Errorf("old prefix running down: %s", got)
	}
	if got := pick(14000, 14400); got != "2001:db8:0:1::10" {
		t.Errorf("both renewed: %s, want the stable choice", got)
	}
	if got := pick(0xffffffff, 14400); got != "2001:db8:0:1::10" {
		t.Errorf("forever: %s", got)
	}
}

func TestPreferredLifetimes(t *testing.T) {
	lt := PreferredLifetimes()
	if runtime.GOOS != "linux" {
		if lt != nil {
			t.Fatal("lifetimes outside Linux")
		}
		return
	}
	if v, ok := lt[netip.MustParseAddr("::1")]; ok && v != 0xffffffff {
		t.Errorf("::1 preferred %d, want forever", v)
	}
	t.Logf("%d addresses", len(lt))
}
