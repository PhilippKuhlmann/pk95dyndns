package demo

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"

	"pk95dyndns/internal/config"
	"pk95dyndns/internal/engine"
	"pk95dyndns/internal/netx"
	"pk95dyndns/internal/store"
)

// history.json is the history of Core's demo (DyndnsDemo::history() in PK95 Core v1.39.0),
// generated once with its generator (Mt19937, crc32 "dyndns.history") and checked against it:
// oldest first, "ago" in seconds before the start.
//
//go:embed history.json
var historyJSON []byte

type pastEvent struct {
	Ago int64 `json:"ago"`
	store.HistoryItem
}

const (
	day         = 86400
	installed   = 47*day + 6*3600 // installation (first detection), seconds ago
	disabledAgo = 33*day + 5*3600 // the DuckDNS name was switched off
)

type seedAccount struct {
	name, provider string
	config         map[string]string
	secrets        map[string]string
	age            int64
}

// The accounts and entries of Core's demo, ids 1, 2, 3 and 1 … 6 in this order.
var accounts = []seedAccount{
	{"Cloudflare (muster.example)", "cloudflare", map[string]string{}, map[string]string{"token": "demo-cloudflare-token"}, 47*day + 5*3600},
	{"deSEC Ausweichname", "desec", map[string]string{"username": ""}, map[string]string{"token": "demo-desec-token"}, 47*day + 4*3600},
	{"DuckDNS (alt)", "duckdns", map[string]string{}, map[string]string{"token": "demo-duckdns-token"}, 46*day + 2*3600},
}

type seedEntry struct {
	host          string
	account       int64
	version, mode string
	iid           string
	options       map[string]any
	enabled       bool
}

func cloudflare(ttl int, create bool) map[string]any {
	return map[string]any{"zone": "muster.example", "ttl": ttl, "proxied": "off", "create_missing": create}
}

var entries = []seedEntry{
	{"home.muster.example", 1, "both", "prefix", "::5054:ff:fe3c:a160", cloudflare(60, false), true},
	{"vpn.muster.example", 1, "both", "prefix", "::3a10:d5ff:fe8e:2a01", cloudflare(60, false), true},
	{"nas.muster.example", 1, "both", "prefix", "::211:32ff:fe7b:4c20", cloudflare(60, false), true},
	{"pk95.muster.example", 1, "both", "host", "", cloudflare(1, true), true},
	{"muster-gmbh.dedyn.io", 2, "both", "host", "", map[string]any{}, true},
	{"muster-vpn.duckdns.org", 3, "ipv4", "", "", map[string]any{}, false},
}

// Settings of the demo: the FRITZ!Box and web services for IPv4, the interface for IPv6.
func Settings() config.Settings {
	return config.Settings{
		CheckIntervalMinutes: 5, ForceUpdateDays: 7, MaxUpdatesPerDay: 48, DNSVerify: true, HistoryDays: 90,
		IPv4Sources: []string{"fritzbox", "http"}, IPv6Sources: []string{"interface", "http"},
		IPv4Services: []string{"https://api.ipify.org", "https://ipv4.icanhazip.com", "https://v4.ident.me", "https://1.1.1.1/cdn-cgi/trace"},
		IPv6Services: []string{"https://api6.ipify.org", "https://ipv6.icanhazip.com", "https://v6.ident.me"},
		FritzBox:     config.FritzBox{URL: "http://192.168.10.1:49000", Mode: "tr064", Username: "pk95-dyndns"},
	}
}

// Seed fills an empty store with the demo data; times are relative to now.
func Seed(st *store.Store, now time.Time) error {
	ms := func(ago int64) int64 { return now.Add(-time.Duration(ago) * time.Second).UnixMilli() }

	var past []pastEvent
	if err := json.Unmarshal(historyJSON, &past); err != nil {
		return fmt.Errorf("demo history: %w", err)
	}

	for _, a := range accounts {
		acc := &store.Account{Name: a.name, Provider: a.provider, Config: a.config, Secrets: a.secrets}
		if err := st.CreateAccount(acc, ms(a.age)); err != nil {
			return err
		}
	}

	prefix := netip.MustParsePrefix(Prefix64)
	for i, s := range entries {
		id := int64(i + 1)
		created := ms(installed - 3600 - id*240)
		e := &store.Entry{Hostname: s.host, AccountID: s.account, IPVersion: s.version, IPv6Mode: s.mode, IPv6IID: s.iid,
			Options: s.options, Enabled: s.enabled}
		if err := st.CreateEntry(e, created); err != nil {
			return err
		}
		if e.ID != id {
			return fmt.Errorf("demo entry %s got id %d", s.host, e.ID)
		}
		// the last successful update of the name (newest event first)
		for j := len(past) - 1; j >= 0; j-- {
			p := past[j]
			if p.Kind == "update" && p.EntryID == id && p.Result == "ok" {
				e.LastIPv4, e.LastUpdateAt, e.LastAttemptAt = p.NewIP, ms(p.Ago), ms(p.Ago)
				break
			}
		}
		if s.enabled && s.version != "ipv4" {
			e.LastIPv6 = IPv6
			if s.mode == "prefix" {
				iid, err := netx.ParseIID(s.iid)
				if err != nil {
					return err
				}
				a, err := netx.Combine(prefix, iid)
				if err != nil {
					return err
				}
				e.LastIPv6 = a.String()
			}
		}
		e.State = "ok"
		if !s.enabled {
			e.State, e.UpdatedAt = "disabled", ms(disabledAgo)
		}
		if err := st.SaveEntry(e); err != nil {
			return err
		}
	}

	lastChange := ms(installed)
	for _, p := range past {
		h := p.HistoryItem
		h.At = ms(p.Ago)
		if err := st.AddHistory(&h); err != nil {
			return err
		}
		if h.Kind == "ip_change" && h.Family == "ipv4" {
			lastChange = h.At
		}
	}

	if err := st.SetJSON("settings", Settings()); err != nil {
		return err
	}
	if err := st.SetSecret("fritzbox_password", "demo-fritzbox-password"); err != nil {
		return err
	}
	checked := now.Add(-2 * time.Minute).UnixMilli()
	ip := engine.IPState{
		IPv4: engine.FamilyState{Address: IPv4, Source: "fritzbox", Since: lastChange, CheckedAt: checked, State: "ok"},
		IPv6: engine.FamilyState{Address: IPv6, Prefix: Prefix64, Source: "interface:" + Interface, PrefixSource: "interface:" + Interface,
			Since: ms(installed), CheckedAt: checked, State: "ok"},
		LastChangeAt: lastChange,
	}
	return st.SetJSON("ip_state", ip)
}
