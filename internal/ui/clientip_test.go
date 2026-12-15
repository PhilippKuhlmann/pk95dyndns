package ui

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

// proxies: 192.0.2.10 (the test client's address), 198.51.100.0/24 and 2001:db8:1::1.
var proxies = []netip.Prefix{netip.MustParsePrefix("192.0.2.10/32"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("2001:db8:1::1/128")}

func TestClientIP(t *testing.T) {
	for _, tc := range []struct {
		name, peer string
		xff        []string // header lines
		want       string
	}{
		{"untrusted peer, forged header", "203.0.113.9:5000", []string{"203.0.113.7"}, "203.0.113.9"},
		{"trusted peer", "192.0.2.10:5000", []string{"203.0.113.7"}, "203.0.113.7"},
		{"forged left part", "192.0.2.10:5000", []string{"203.0.113.99, 192.0.2.10, 203.0.113.7"}, "203.0.113.7"},
		{"forged garbage on the left", "192.0.2.10:5000", []string{"x, 203.0.113.7"}, "203.0.113.7"},
		{"two proxies in the chain", "192.0.2.10:5000", []string{"203.0.113.7, 198.51.100.4"}, "203.0.113.7"},
		{"two header lines", "192.0.2.10:5000", []string{"203.0.113.99", "203.0.113.7"}, "203.0.113.7"},
		{"no header", "192.0.2.10:5000", nil, "192.0.2.10"},
		{"empty header", "192.0.2.10:5000", []string{""}, "192.0.2.10"},
		{"invalid header", "192.0.2.10:5000", []string{"203.0.113.7, unknown"}, "192.0.2.10"},
		{"only proxies", "192.0.2.10:5000", []string{"198.51.100.4"}, "192.0.2.10"},
		{"IPv6 peer and visitor", "[2001:db8:1::1]:5000", []string{"2001:db8:2::5"}, "2001:db8:2::5"},
		{"mapped peer", "[::ffff:192.0.2.10]:5000", []string{"203.0.113.7"}, "203.0.113.7"},
		{"mapped entries", "192.0.2.10:5000", []string{"::ffff:203.0.113.7, ::ffff:198.51.100.4"}, "203.0.113.7"},
	} {
		r := httptest.NewRequest("GET", "/login", nil)
		r.RemoteAddr = tc.peer
		for _, v := range tc.xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		u := &UI{c: Config{TrustedProxies: proxies}}
		if got := u.clientIP(r); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
		// without PK95_TRUSTED_PROXIES the header never counts
		if got, peer := (&UI{}).clientIP(r), netip.MustParseAddrPort(tc.peer).Addr().String(); got != peer {
			t.Errorf("%s, no proxies: %s, want %s", tc.name, got, peer)
		}
	}
}

// try logs in as admin from a fresh browser, with xff as the X-Forwarded-For of the request.
func try(t *testing.T, u *UI, pass, xff string) int {
	t.Helper()
	c := newClient(t, u)
	token := find(t, formToken, text(t, c.do("GET", "/login", "")))
	return c.do("POST", "/login", form("csrf_token", token, "username", "admin", "password", pass), "X-Forwarded-For", xff).StatusCode
}

// Behind a trusted proxy wrong passwords lock out only the visitor who typed them, although all
// share the proxy's address and the one user name.
func TestLoginLimitBehindProxy(t *testing.T) {
	u := newUI(t, Config{Password: password, TrustedProxies: proxies})
	for i := 0; i < loginMaxAttempts; i++ {
		// another forged address on the left each time does not help
		if s := try(t, u, "falsch", netip.AddrFrom4([4]byte{203, 0, 113, byte(100 + i)}).String()+", 203.0.113.7"); s != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i+1, s)
		}
	}
	if s := try(t, u, password, "203.0.113.7"); s != http.StatusTooManyRequests {
		t.Errorf("the visitor after %d failures: %d", loginMaxAttempts, s)
	}
	if s := try(t, u, password, "203.0.113.8"); s != http.StatusSeeOther {
		t.Errorf("another visitor: %d", s)
	}

	// an IPv6 visitor counts by /64
	for i := 0; i < loginMaxAttempts; i++ {
		if s := try(t, u, "falsch", "2001:db8:2::"+string(rune('1'+i))); s != http.StatusUnauthorized {
			t.Fatalf("IPv6 attempt %d: %d", i+1, s)
		}
	}
	if s := try(t, u, password, "2001:db8:2::ff"); s != http.StatusTooManyRequests {
		t.Errorf("same /64: %d", s)
	}
	if s := try(t, u, password, "2001:db8:2:1::ff"); s != http.StatusSeeOther {
		t.Errorf("another /64: %d", s)
	}
}

// Without PK95_TRUSTED_PROXIES a forged header neither helps the attacker nor changes the limit.
func TestLoginLimitIgnoresForgedHeader(t *testing.T) {
	u := newUI(t, Config{Password: password})
	for i := 0; i < loginMaxAttempts; i++ {
		if s := try(t, u, "falsch", netip.AddrFrom4([4]byte{203, 0, 113, byte(i + 1)}).String()); s != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i+1, s)
		}
	}
	if s := try(t, u, password, "203.0.113.200"); s != http.StatusTooManyRequests {
		t.Errorf("after %d failures: %d", loginMaxAttempts, s)
	}
}

// The password confirmation and the passkey login count for the same visitor address.
func TestConfirmLimitBehindProxy(t *testing.T) {
	u := newUI(t, Config{Password: password, TrustedProxies: proxies})
	c := newClient(t, u)
	csrf := c.login("admin", password)
	confirm := func(pass, xff string) int {
		return c.do("POST", "/account/confirm", `{"password":"`+pass+`"}`, "X-CSRF-Token", csrf, "X-Forwarded-For", xff).StatusCode
	}
	for i := 0; i < loginMaxAttempts; i++ {
		if s := confirm("falsch", "203.0.113.7"); s != http.StatusUnprocessableEntity {
			t.Fatalf("attempt %d: %d", i+1, s)
		}
	}
	if s := confirm(password, "203.0.113.7"); s != http.StatusTooManyRequests {
		t.Errorf("the visitor: %d", s)
	}
	if s := confirm(password, "203.0.113.8"); s != http.StatusNoContent {
		t.Errorf("another visitor: %d", s)
	}
	r := httptest.NewRequest("POST", "/login/passkey", nil)
	r.RemoteAddr = "192.0.2.10:5000"
	r.Header.Set("X-Forwarded-For", "203.0.113.7")
	if !u.limiter.blocked(u.ipKey(r)) {
		t.Error("the passkey login does not share the visitor's limit")
	}
}
