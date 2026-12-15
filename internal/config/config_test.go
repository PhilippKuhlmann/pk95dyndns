package config

import (
	"fmt"
	"testing"
)

// PK95_TRUSTED_PROXIES: IPs and CIDRs; invalid entries are left out, the others still count.
func TestTrustedProxies(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", "[]"},
		{" , ", "[]"},
		{"192.0.2.10", "[192.0.2.10/32]"},
		{"192.0.2.10, 198.51.100.7/24,2001:db8::1", "[192.0.2.10/32 198.51.100.0/24 2001:db8::1/128]"},
		{"::ffff:192.0.2.10, ::ffff:198.51.100.0/120", "[192.0.2.10/32 198.51.100.0/24]"},
		{"proxy.example.com,192.0.2.10/33,fe80::1%eth0,192.0.2.10", "[192.0.2.10/32]"},
	} {
		t.Setenv("PK95_TRUSTED_PROXIES", tc.in)
		if got := fmt.Sprint(FromEnv().TrustedProxies); got != tc.want {
			t.Errorf("%q: %s, want %s", tc.in, got, tc.want)
		}
	}
}
