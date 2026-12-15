// Package config holds the environment and the app settings (GET/PUT /api/settings).
package config

import (
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"unicode"

	"pk95dyndns/internal/netx"
)

// Env is the process environment.
type Env struct {
	Listen    string
	DataDir   string
	SecretKey string
	CoreMode  bool
	CoreURL   string
	CoreToken string
	Token     string // standalone API token

	// The standalone web interface (internal/ui): on only with a password.
	UIUser         string
	UIPassword     string
	UIPasswordHash string         // bcrypt
	UIURL          string         // https address of the interface (passkeys)
	TrustedProxies []netip.Prefix // reverse proxies whose X-Forwarded-For counts (login limit)

	// Demo mode (PK95_DEMO): sample data in a temporary directory, no outgoing connections.
	// Ignored under Core.
	Demo bool
}

// FromEnv reads the environment.
func FromEnv() Env {
	e := Env{
		Listen:    getenv("PK95DYNDNS_LISTEN", "0.0.0.0:8470"),
		DataDir:   getenv("PK95DYNDNS_DATA_DIR", "/var/lib/pk95dyndns"),
		SecretKey: os.Getenv("PK95DYNDNS_SECRET_KEY"),
		CoreMode:  os.Getenv("PK95_CORE_MODE") == "1",
		CoreURL:   os.Getenv("PK95_CORE_URL"),
		CoreToken: os.Getenv("PK95_CORE_TOKEN"),
		Token:     os.Getenv("PK95DYNDNS_TOKEN"),

		UIUser:         getenv("PK95_UI_USER", "admin"),
		UIPassword:     os.Getenv("PK95_UI_PASSWORD"),
		UIPasswordHash: os.Getenv("PK95_UI_PASSWORD_HASH"),
		UIURL:          os.Getenv("PK95_UI_URL"),
		TrustedProxies: parseProxies(os.Getenv("PK95_TRUSTED_PROXIES")),
		Demo:           truthy(os.Getenv("PK95_DEMO")),
	}
	return e
}

// parseProxies reads PK95_TRUSTED_PROXIES: IPs or CIDRs separated by commas (or spaces). An
// invalid entry is logged and ignored.
func parseProxies(v string) []netip.Prefix {
	var out []netip.Prefix
	for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		p, err := netip.ParsePrefix(f)
		if err != nil {
			a, err := netip.ParseAddr(f)
			if err != nil || a.Zone() != "" {
				slog.Warn("PK95_TRUSTED_PROXIES: not an IP address or CIDR, ignored", "entry", f)
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Addr().Is4In6() && p.Bits() >= 96 { // ::ffff:192.0.2.10 is 192.0.2.10
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		out = append(out, p.Masked())
	}
	return out
}

// truthy: 1, true, yes or on.
func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// FritzBox is the router connection. The password lives encrypted in the store, not here.
type FritzBox struct {
	URL      string `json:"url"`
	Mode     string `json:"mode"` // igd | tr064
	Username string `json:"username"`
}

// Settings are the app settings.
type Settings struct {
	CheckIntervalMinutes int      `json:"check_interval_minutes"`
	ForceUpdateDays      int      `json:"force_update_days"`
	MaxUpdatesPerDay     int      `json:"max_updates_per_day"`
	DNSVerify            bool     `json:"dns_verify"`
	HistoryDays          int      `json:"history_days"`
	IPv4Sources          []string `json:"ipv4_sources"`
	IPv6Sources          []string `json:"ipv6_sources"`
	IPv4Services         []string `json:"ipv4_services"`
	IPv6Services         []string `json:"ipv6_services"`
	IPv6Interface        string   `json:"ipv6_interface"`
	FritzBox             FritzBox `json:"fritzbox"`
}

// Defaults returns the default settings.
func Defaults() Settings {
	return Settings{
		CheckIntervalMinutes: 5,
		ForceUpdateDays:      7,
		MaxUpdatesPerDay:     48,
		HistoryDays:          90,
		IPv4Sources:          []string{"http"},
		IPv6Sources:          []string{"interface", "http"},
		IPv4Services: []string{"https://api.ipify.org", "https://ipv4.icanhazip.com", "https://v4.ident.me",
			"https://1.1.1.1/cdn-cgi/trace"},
		IPv6Services: []string{"https://api6.ipify.org", "https://ipv6.icanhazip.com", "https://v6.ident.me"},
		FritzBox:     FritzBox{URL: "http://fritz.box:49000", Mode: "igd"},
	}
}

// Normalize fills missing values with defaults (settings stored by an older version).
func (s *Settings) Normalize() {
	d := Defaults()
	if s.CheckIntervalMinutes == 0 {
		s.CheckIntervalMinutes = d.CheckIntervalMinutes
	}
	if s.MaxUpdatesPerDay == 0 {
		s.MaxUpdatesPerDay = d.MaxUpdatesPerDay
	}
	if s.HistoryDays == 0 {
		s.HistoryDays = d.HistoryDays
	}
	if s.IPv4Sources == nil {
		s.IPv4Sources = d.IPv4Sources
	}
	if s.IPv6Sources == nil {
		s.IPv6Sources = d.IPv6Sources
	}
	if len(s.IPv4Services) == 0 {
		s.IPv4Services = d.IPv4Services
	}
	if len(s.IPv6Services) == 0 {
		s.IPv6Services = d.IPv6Services
	}
	if s.FritzBox.URL == "" {
		s.FritzBox.URL = d.FritzBox.URL
	}
	if s.FritzBox.Mode == "" {
		s.FritzBox.Mode = d.FritzBox.Mode
	}
}

// Validate checks the settings; errors are keyed by JSON path. ifaceExists reports whether
// a network interface exists (nil skips the check).
func (s Settings) Validate(ifaceExists func(string) bool) map[string]string {
	errs := map[string]string{}
	rng := func(key string, v, lo, hi int) {
		if v < lo || v > hi {
			errs[key] = fmt.Sprintf("Erlaubt: %d bis %d.", lo, hi)
		}
	}
	rng("check_interval_minutes", s.CheckIntervalMinutes, 1, 60)
	rng("force_update_days", s.ForceUpdateDays, 0, 60)
	rng("max_updates_per_day", s.MaxUpdatesPerDay, 4, 288)
	rng("history_days", s.HistoryDays, 7, 365)
	if len(s.IPv4Sources) == 0 {
		errs["ipv4_sources"] = "Mindestens eine Quelle wählen."
	}
	checkSources(errs, "ipv4_sources", s.IPv4Sources, []string{"http", "fritzbox"})
	checkSources(errs, "ipv6_sources", s.IPv6Sources, []string{"interface", "http", "fritzbox"})
	checkServices(errs, "ipv4_services", s.IPv4Services)
	checkServices(errs, "ipv6_services", s.IPv6Services)
	if s.IPv6Interface != "" {
		if len(s.IPv6Interface) > 15 || strings.ContainsAny(s.IPv6Interface, "/ \t") {
			errs["ipv6_interface"] = "Ungültiger Schnittstellenname."
		} else if ifaceExists != nil && !ifaceExists(s.IPv6Interface) {
			errs["ipv6_interface"] = "Diese Schnittstelle gibt es nicht."
		}
	}
	if u, err := url.Parse(s.FritzBox.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		errs["fritzbox.url"] = "Ungültige Adresse."
	} else if !netx.IsPrivateHost(u.Hostname()) {
		errs["fritzbox.url"] = "Die FRITZ!Box muss im LAN liegen (private Adresse oder fritz.box)."
	}
	switch s.FritzBox.Mode {
	case "igd", "tr064":
	default:
		errs["fritzbox.mode"] = "Ungültige Auswahl."
	}
	if len(s.FritzBox.Username) > 64 {
		errs["fritzbox.username"] = "Zu lang."
	}
	return errs
}

func checkSources(errs map[string]string, key string, got, allowed []string) {
	seen := map[string]bool{}
	for i, v := range got {
		ok := false
		for _, a := range allowed {
			ok = ok || v == a
		}
		if !ok {
			errs[fmt.Sprintf("%s.%d", key, i)] = "Unbekannte Quelle."
		} else if seen[v] {
			errs[fmt.Sprintf("%s.%d", key, i)] = "Doppelt."
		}
		seen[v] = true
	}
}

func checkServices(errs map[string]string, key string, got []string) {
	if len(got) < 1 || len(got) > 10 {
		errs[key] = "1 bis 10 Adressen."
		return
	}
	for i, v := range got {
		u, err := url.Parse(v)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			errs[fmt.Sprintf("%s.%d", key, i)] = "Nur https://-Adressen."
		}
	}
}
