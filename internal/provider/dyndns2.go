package provider

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// IPv6 styles of DynDNS2 servers.
const (
	v6Combined = "combined" // myip=<v4>,<v6>
	v6MyIPv6   = "myipv6"   // myip=<v4>&myipv6=<v6>
	v6MyIP6    = "myip6"    // myip=<v4>&myip6=<v6>
	v6Separate = "separate" // one request per family, both with myip
)

// dyndns2 is a DynDNS2 server (/nic/update with Basic auth). The provider details were
// checked against public provider docs and widely used client configurations; each
// constructor names its source. Real accounts: manual acceptance (README).
type dyndns2 struct {
	info            Info
	server          string // "" = config "server" (generic provider)
	v6style         string // "" = config "ipv6_param" (generic provider)
	userDefaultHost bool   // empty username → the hostname
}

func (d *dyndns2) Info() Info { return d.info }

func (d *dyndns2) Test(context.Context, *Client, Request) TestResult {
	return TestResult{Message: "Dieser Anbieter kann Zugangsdaten nur mit einer Aktualisierung prüfen."}
}

func (d *dyndns2) Update(ctx context.Context, c *Client, r Request) Result {
	server := d.server
	if server == "" {
		server = r.Config["server"]
	}
	style := d.v6style
	if style == "" {
		style = r.Config["ipv6_param"]
	}
	if style == "" {
		style = v6Combined
	}
	user := r.Config["username"]
	if user == "" && d.userDefaultHost {
		user = r.Hostname
	}
	pass := r.Secrets["password"]

	if style == v6Separate && r.IPv4 != "" && r.IPv6 != "" {
		res := d.send(ctx, c, server, user, pass, url.Values{"hostname": {r.Hostname}, "myip": {r.IPv4}})
		if res.Class != ClassOK {
			return res
		}
		res6 := d.send(ctx, c, server, user, pass, url.Values{"hostname": {r.Hostname}, "myip": {r.IPv6}})
		if res6.Class == ClassOK && (res.Code == "good" || res6.Code == "good") {
			res6.Code, res6.Message = "good", Message("good")
		}
		return res6
	}
	q := url.Values{"hostname": {r.Hostname}}
	switch style {
	case v6MyIPv6, v6MyIP6:
		if r.IPv4 != "" {
			q.Set("myip", r.IPv4)
		}
		if r.IPv6 != "" {
			q.Set(style, r.IPv6)
		}
	default: // combined, or separate with one family
		var ips []string
		for _, ip := range []string{r.IPv4, r.IPv6} {
			if ip != "" {
				ips = append(ips, ip)
			}
		}
		q.Set("myip", strings.Join(ips, ","))
	}
	return d.send(ctx, c, server, user, pass, q)
}

func (d *dyndns2) send(ctx context.Context, c *Client, server, user, pass string, q url.Values) Result {
	u, err := url.Parse(server)
	if err != nil {
		return Result{Class: ClassEntry, Code: "config", Message: "Die Server-Adresse ist ungültig."}
	}
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return Result{Class: ClassEntry, Code: "config", Message: "Die Server-Adresse ist ungültig."}
	}
	req.SetBasicAuth(user, pass)
	resp, err := c.do(req)
	if err != nil {
		return netError(err)
	}
	return parseDynDNS2(resp)
}

// parseDynDNS2 interprets a DynDNS2 answer (first non-empty line, first word). Unknown
// answers fall back to the HTTP status; an unknown 2xx answer counts as transient.
func parseDynDNS2(resp *response) Result {
	word := ""
	for _, line := range strings.Split(resp.Body, "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			word = strings.ToLower(f[0])
			break
		}
	}
	switch word {
	case "good":
		return Result{Class: ClassOK, Code: "good", Message: Message("good")}
	case "nochg":
		return Result{Class: ClassOK, Code: "nochg", Message: Message("nochg")}
	case "badauth", "unauthorized":
		return Result{Class: ClassAuth, Code: "badauth", Message: Message("badauth")}
	case "nohost", "notfqdn", "numhost":
		return Result{Class: ClassEntry, Code: word, Message: Message(word)}
	case "!yours":
		return Result{Class: ClassEntry, Code: "notyours", Message: Message("notyours")}
	case "abuse":
		return Result{Class: ClassAbuse, Code: "abuse", Message: Message("abuse")}
	case "badagent":
		return Result{Class: ClassAbuse, Code: "badagent", Message: Message("badagent")}
	case "!donator":
		return Result{Class: ClassAbuse, Code: "notdonator", Message: Message("notdonator")}
	case "dnserr", "911":
		// DynDNS2 spec: wait at least 30 minutes.
		ra := resp.RetryAfter
		if ra < 30*time.Minute {
			ra = 30 * time.Minute
		}
		return Result{Class: ClassTransient, Code: word, Message: Message(word), RetryAfter: ra}
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return httpStatusResult(resp)
	}
	return Result{Class: ClassTransient, Code: "unknown", Message: Message("unknown") + " " + Snippet(resp.Body)}
}

func userField(label, help string, required bool) Field {
	return Field{Key: "username", Label: label, Type: "string", Required: required, Help: help}
}

func passField(label, help string) Field {
	return Field{Key: "password", Label: label, Type: "string", Secret: true, Required: true, Help: help}
}

// spDYN: https://wiki.securepoint.de/SPDyn – DynDNS2, the update token can replace the password
// (user = hostname); IPv4 and IPv6 combined in myip (the FRITZ!Box template of Securepoint).
func newSpdyn(b Bases) Provider {
	return &dyndns2{
		server: b.get("spdyn", "https://update.spdyn.de") + "/nic/update", v6style: v6Combined, userDefaultHost: true,
		info: Info{ID: "spdyn", Name: "spDYN / SPDNS (Securepoint)", Families: bothFams, IPVersions: allVersions,
			Combined: true, Help: "Mit Update-Token: Benutzername leer lassen (der Hostname wird verwendet) und den Token als Passwort eintragen.",
			DocsURL: "https://wiki.securepoint.de/SPDyn",
			AccountFields: []Field{userField("Benutzername", "Leer = Hostname (bei Anmeldung mit Update-Token).", false),
				passField("Passwort oder Update-Token", "")}},
	}
}

// Strato: https://www.strato.de/faq/domains/so-einfach-richten-sie-dyndns-fuer-ihre-domains-ein/ –
// user = domain, DynDNS password; IPv4 and IPv6 combined in myip.
func newStrato(b Bases) Provider {
	return &dyndns2{
		server: b.get("strato", "https://dyndns.strato.com") + "/nic/update", v6style: v6Combined,
		info: Info{ID: "strato", Name: "Strato", Families: bothFams, IPVersions: allVersions, Combined: true,
			Help:    "DynDNS muss im Strato-Kundenlogin für die Domain aktiviert sein.",
			DocsURL: "https://www.strato.de/faq/domains/so-einfach-richten-sie-dyndns-fuer-ihre-domains-ein/",
			AccountFields: []Field{userField("Benutzername (Domain)", "Die Domain, z. B. example.com.", true),
				passField("DynDNS-Passwort", "")}},
	}
}

// Dynu: https://www.dynu.com/DynamicDNS/IP-Update-Protocol – myip and myipv6.
func newDynu(b Bases) Provider {
	return &dyndns2{
		server: b.get("dynu", "https://api.dynu.com") + "/nic/update", v6style: v6MyIPv6,
		info: Info{ID: "dynu", Name: "Dynu", Families: bothFams, IPVersions: allVersions, Combined: true,
			DocsURL: "https://www.dynu.com/DynamicDNS/IP-Update-Protocol",
			AccountFields: []Field{userField("Benutzername", "", true),
				passField("Passwort", "Kontopasswort oder das IP-Update-Passwort.")}},
	}
}

// No-IP: https://www.noip.com/integrate/request – IPv4 and IPv6 comma separated in myip,
// a User-Agent with program name and version is mandatory.
func newNoIP(b Bases) Provider {
	return &dyndns2{
		server: b.get("noip", "https://dynupdate.no-ip.com") + "/nic/update", v6style: v6Combined,
		info: Info{ID: "noip", Name: "No-IP", Families: bothFams, IPVersions: allVersions, Combined: true,
			Help:    "Kostenlose Hostnamen müssen bei No-IP alle 30 Tage bestätigt werden.",
			DocsURL: "https://www.noip.com/integrate/request",
			AccountFields: []Field{userField("Benutzername", "Benutzername oder DDNS-Key-Benutzer.", true),
				passField("Passwort", "Passwort oder DDNS-Key-Passwort.")}},
	}
}

// all-inkl: DynDNS user from the KAS; myip and myip6 (no official public docs; used by common
// clients against dyndns.kasserver.com).
func newAllInkl(b Bases) Provider {
	return &dyndns2{
		server: b.get("allinkl", "https://dyndns.kasserver.com") + "/", v6style: v6MyIP6,
		info: Info{ID: "allinkl", Name: "all-inkl (KAS)", Families: bothFams, IPVersions: allVersions, Combined: true,
			Help:          "Den DDNS-Benutzer legt man im KAS unter „Tools → DDNS-Einstellungen“ an.",
			DocsURL:       "https://all-inkl.com/wichtig/anleitungen/kas/tools/ddns-einstellungen/",
			AccountFields: []Field{userField("DDNS-Benutzer", "", true), passField("Passwort", "")}},
	}
}

func newGenericDynDNS2() Provider {
	return &dyndns2{
		info: Info{ID: "dyndns2", Name: "Generisch (DynDNS2)", Families: bothFams, IPVersions: allVersions, Combined: true,
			Help: "Für Anbieter mit dem verbreiteten DynDNS2-Protokoll (/nic/update).",
			AccountFields: []Field{
				{Key: "server", Label: "Update-Adresse", Type: "url", Required: true,
					Placeholder: "https://dyndns.example.com/nic/update", Help: "Vollständige Adresse inklusive /nic/update."},
				userField("Benutzername", "", true),
				passField("Passwort oder Token", ""),
				{Key: "ipv6_param", Label: "IPv6-Übergabe", Type: "select", Default: v6Combined, Options: []Option{
					{Value: v6Combined, Label: "myip=IPv4,IPv6"},
					{Value: v6MyIPv6, Label: "myip und myipv6"},
					{Value: v6MyIP6, Label: "myip und myip6"},
					{Value: v6Separate, Label: "Getrennte Anfragen"},
				}},
			}},
	}
}

// IPv64.net: https://ipv64.net/dyndns_updater_api – key as Bearer token (keeps it out of
// the URL), domain, ip and ip6.
type ipv64 struct{ base string }

func newIPv64(b Bases) Provider { return &ipv64{base: b.get("ipv64", "https://ipv64.net")} }

func (p *ipv64) Info() Info {
	return Info{ID: "ipv64", Name: "IPv64.net", Families: bothFams, IPVersions: allVersions, Combined: true,
		Help:          "Den DynDNS-Update-Key findet man im IPv64-Konto unter „DynDNS Updater“.",
		DocsURL:       "https://ipv64.net/dyndns_updater_api",
		AccountFields: []Field{{Key: "key", Label: "DynDNS-Update-Key", Type: "string", Secret: true, Required: true}}}
}

func (p *ipv64) Test(context.Context, *Client, Request) TestResult {
	return TestResult{Message: "Dieser Anbieter kann Zugangsdaten nur mit einer Aktualisierung prüfen."}
}

func (p *ipv64) Update(ctx context.Context, c *Client, r Request) Result {
	q := url.Values{"domain": {r.Hostname}, "output": {"min"}}
	if r.IPv4 != "" {
		q.Set("ip", r.IPv4)
	}
	if r.IPv6 != "" {
		q.Set("ip6", r.IPv6)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.base+"/nic/update?"+q.Encode(), nil)
	if err != nil {
		return Result{Class: ClassEntry, Code: "config", Message: err.Error()}
	}
	req.Header.Set("Authorization", "Bearer "+r.Secrets["key"])
	resp, err := c.do(req)
	if err != nil {
		return netError(err)
	}
	res := parseDynDNS2(resp)
	if res.Code == "unknown" && strings.HasPrefix(strings.ToLower(strings.TrimSpace(resp.Body)), "fail") {
		res.Code, res.Message = "fail", "IPv64 meldet einen Fehler: "+Snippet(resp.Body)
	}
	return res
}

// DuckDNS: https://www.duckdns.org/spec.jsp – token only as query parameter; answers OK/KO.
// IPv6-only is not offered: without ip=, DuckDNS sets the A record to the request's source address.
type duckdns struct{ base string }

func newDuckDNS(b Bases) Provider { return &duckdns{base: b.get("duckdns", "https://www.duckdns.org")} }

func (p *duckdns) Info() Info {
	return Info{ID: "duckdns", Name: "DuckDNS", Families: bothFams, IPVersions: []string{"ipv4", "both"}, Combined: true,
		NeedsIPv4:     true,
		HostSuffix:    ".duckdns.org",
		Help:          "Hostname vollständig angeben, z. B. beispiel.duckdns.org.",
		DocsURL:       "https://www.duckdns.org/spec.jsp",
		AccountFields: []Field{{Key: "token", Label: "Token", Type: "string", Secret: true, Required: true}}}
}

func (p *duckdns) Test(context.Context, *Client, Request) TestResult {
	return TestResult{Message: "Dieser Anbieter kann Zugangsdaten nur mit einer Aktualisierung prüfen."}
}

func (p *duckdns) Update(ctx context.Context, c *Client, r Request) Result {
	sub := strings.TrimSuffix(r.Hostname, ".duckdns.org")
	if sub == r.Hostname || strings.Contains(sub, ".") {
		return Result{Class: ClassEntry, Code: "notfqdn", Message: "Der Hostname muss <name>.duckdns.org lauten."}
	}
	if r.IPv4 == "" { // DuckDNS would set the A record to the request's source address
		return Result{Class: ClassTransient, Code: "no_ipv4", RetryAfter: 30 * time.Minute,
			Message: "Ohne eigene öffentliche IPv4-Adresse würde DuckDNS die Adresse des Netzbetreibers eintragen. Neuer Versuch, sobald eine erkannt ist."}
	}
	q := url.Values{"domains": {sub}, "token": {r.Secrets["token"]}, "verbose": {"true"}, "ip": {r.IPv4}}
	if r.IPv6 != "" {
		q.Set("ipv6", r.IPv6)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.base+"/update?"+q.Encode(), nil)
	if err != nil {
		return Result{Class: ClassEntry, Code: "config", Message: "Ungültige Anfrage."}
	}
	resp, err := c.do(req)
	if err != nil {
		return netError(err)
	}
	lines := strings.Fields(resp.Body)
	switch {
	case len(lines) > 0 && lines[0] == "OK":
		if strings.Contains(resp.Body, "NOCHANGE") {
			return Result{Class: ClassOK, Code: "nochg", Message: Message("nochg")}
		}
		return Result{Class: ClassOK, Code: "good", Message: Message("good")}
	case len(lines) > 0 && lines[0] == "KO":
		// DuckDNS does not tell a wrong token from a wrong name apart.
		return Result{Class: ClassAuth, Code: "badauth", Message: "DuckDNS lehnt die Anfrage ab (KO): Token oder Name falsch."}
	case resp.Status < 200 || resp.Status >= 300:
		return httpStatusResult(resp)
	}
	return Result{Class: ClassTransient, Code: "unknown", Message: Message("unknown") + " " + Snippet(resp.Body)}
}

// deSEC: https://desec.readthedocs.io/en/latest/dyndns/update-api.html – Basic auth (user =
// hostname), myipv4/myipv6; "preserve" keeps the record of a family this entry does not manage.
type desec struct{ base string }

func newDesec(b Bases) Provider { return &desec{base: b.get("desec", "https://update.dedyn.io")} }

func (p *desec) Info() Info {
	return Info{ID: "desec", Name: "deSEC", Families: bothFams, IPVersions: allVersions, Combined: true,
		Help:    "Token mit DynDNS-Berechtigung aus dem deSEC-Konto.",
		DocsURL: "https://desec.readthedocs.io/en/latest/dyndns/update-api.html",
		AccountFields: []Field{userField("Benutzername", "Leer = Hostname.", false),
			{Key: "token", Label: "Token", Type: "string", Secret: true, Required: true}}}
}

func (p *desec) Test(context.Context, *Client, Request) TestResult {
	return TestResult{Message: "Dieser Anbieter kann Zugangsdaten nur mit einer Aktualisierung prüfen."}
}

func (p *desec) Update(ctx context.Context, c *Client, r Request) Result {
	v4, v6 := r.IPv4, r.IPv6
	if v4 == "" {
		v4 = "preserve"
	}
	if v6 == "" {
		v6 = "preserve"
	}
	q := url.Values{"hostname": {r.Hostname}, "myipv4": {v4}, "myipv6": {v6}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.base+"/?"+q.Encode(), nil)
	if err != nil {
		return Result{Class: ClassEntry, Code: "config", Message: "Ungültige Anfrage."}
	}
	user := r.Config["username"]
	if user == "" {
		user = r.Hostname
	}
	req.SetBasicAuth(user, r.Secrets["token"])
	resp, err := c.do(req)
	if err != nil {
		return netError(err)
	}
	return parseDynDNS2(resp)
}
