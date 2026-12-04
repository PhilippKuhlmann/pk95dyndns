package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// jsonRequest sends a JSON request (body may be nil) with the given auth header.
func jsonRequest(ctx context.Context, c *Client, method, u string, header map[string]string, body any) (*response, error) {
	var rd *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	var req *http.Request
	var err error
	if rd != nil {
		req, err = http.NewRequestWithContext(ctx, method, u, rd)
	} else {
		req, err = http.NewRequestWithContext(ctx, method, u, nil)
	}
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	return c.do(req)
}

func familyType(fam string) string {
	if fam == "ipv6" {
		return "AAAA"
	}
	return "A"
}

// combine merges per-family results: the first failure wins, otherwise "good" if anything changed.
func combine(results []Result, state map[string]string) Result {
	out := Result{Class: ClassOK, Code: "nochg", Message: Message("nochg"), State: state}
	for _, r := range results {
		if r.Class != ClassOK {
			r.State = state
			return r
		}
		if r.Code == "good" {
			out.Code, out.Message = "good", Message("good")
		}
	}
	return out
}

func notTestable() TestResult {
	return TestResult{Message: "Dieser Anbieter kann Zugangsdaten nur mit einer Aktualisierung prüfen."}
}

func testOK(msg string) TestResult { return TestResult{OK: boolp(true), Message: msg} }

func testFailed(r Result) TestResult {
	return TestResult{OK: boolp(false), Code: r.Code, Message: r.Message}
}

// ---------------------------------------------------------------- Cloudflare

// Cloudflare API v4: https://developers.cloudflare.com/api/resources/dns/subresources/records/
type cloudflare struct{ base string }

func newCloudflare(b Bases) Provider {
	return &cloudflare{base: b.get("cloudflare", "https://api.cloudflare.com/client/v4")}
}

func (p *cloudflare) Info() Info {
	return Info{ID: "cloudflare", Name: "Cloudflare", Families: bothFams, IPVersions: allVersions,
		CanCreate: true, CanTest: true,
		Help:          "API-Token mit der Berechtigung „Zone → DNS → Bearbeiten“ für die betroffene Zone.",
		DocsURL:       "https://developers.cloudflare.com/api/",
		AccountFields: []Field{{Key: "token", Label: "API-Token", Type: "string", Secret: true, Required: true}},
		EntryFields: []Field{
			{Key: "zone", Label: "Zone", Type: "string", Help: "Leer lassen, um die Zone aus dem Hostnamen zu ermitteln."},
			{Key: "ttl", Label: "TTL", Type: "int", Default: 0, Min: intp(0), Max: intp(86400),
				Help: "0 = unverändert, 1 = automatisch, sonst 60 bis 86400 Sekunden."},
			{Key: "proxied", Label: "Über Cloudflare leiten", Type: "select", Default: "keep", Options: []Option{
				{Value: "keep", Label: "Unverändert"}, {Value: "on", Label: "Ja"}, {Value: "off", Label: "Nein"}}},
			{Key: "create_missing", Label: "Eintrag anlegen, falls er fehlt", Type: "bool", Default: false},
		}}
}

type cfEnvelope struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result     json.RawMessage `json:"result"`
	ResultInfo struct {
		TotalCount int `json:"total_count"`
	} `json:"result_info"`
}

type cfRecord struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
	Proxied bool   `json:"proxied"`
}

func (p *cloudflare) call(ctx context.Context, c *Client, token, method, path string, body any) (*cfEnvelope, Result) {
	resp, err := jsonRequest(ctx, c, method, p.base+path, map[string]string{"Authorization": "Bearer " + token}, body)
	if err != nil {
		return nil, netError(err)
	}
	var env cfEnvelope
	_ = json.Unmarshal([]byte(resp.Body), &env)
	if resp.Status >= 200 && resp.Status < 300 && env.Success {
		return &env, Result{Class: ClassOK}
	}
	for _, e := range env.Errors {
		switch e.Code {
		case 9109, 10000, 6003, 6111, 1000: // invalid token, authentication error, bad headers
			return nil, Result{Class: ClassAuth, Code: "badauth", Message: Message("badauth")}
		}
	}
	res := httpStatusResult(resp)
	if res.Class == ClassOK { // 2xx with success=false
		res = Result{Class: ClassEntry, Code: "config"}
	}
	if len(env.Errors) > 0 && res.Class != ClassAuth {
		res.Message = fmt.Sprintf("Cloudflare: %s (Code %d)", env.Errors[0].Message, env.Errors[0].Code)
	}
	return nil, res
}

func (p *cloudflare) findZone(ctx context.Context, c *Client, token, host, zone string) (id, name string, res Result) {
	cands := zoneCandidates(host)
	if zone != "" {
		cands = []string{zone}
	}
	for _, z := range cands {
		env, r := p.call(ctx, c, token, http.MethodGet, "/zones?"+url.Values{"name": {z}}.Encode(), nil)
		if r.Class != ClassOK {
			return "", "", r
		}
		var zones []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		_ = json.Unmarshal(env.Result, &zones)
		if len(zones) > 0 {
			return zones[0].ID, zones[0].Name, Result{Class: ClassOK}
		}
	}
	return "", "", Result{Class: ClassEntry, Code: "nohost",
		Message: "Cloudflare: Keine passende Zone gefunden (oder der Token darf sie nicht sehen)."}
}

func (p *cloudflare) Update(ctx context.Context, c *Client, r Request) Result {
	token := r.Secrets["token"]
	zone := optString(r.Options, "zone", "")
	state := map[string]string{"zone_id": r.State["zone_id"], "zone_name": r.State["zone_name"]}
	if state["zone_id"] == "" || (zone != "" && zone != state["zone_name"]) {
		id, name, res := p.findZone(ctx, c, token, r.Hostname, zone)
		if res.Class != ClassOK {
			return res
		}
		state = map[string]string{"zone_id": id, "zone_name": name}
	}
	var results []Result
	for _, f := range []struct{ fam, ip string }{{"ipv4", r.IPv4}, {"ipv6", r.IPv6}} {
		if f.ip == "" {
			continue
		}
		results = append(results, p.setRecord(ctx, c, token, state["zone_id"], r, familyType(f.fam), f.ip))
		if results[len(results)-1].Class != ClassOK {
			break
		}
	}
	res := combine(results, state)
	if res.Code == "nohost" { // the cached zone may be gone: look it up again next time
		res.State = map[string]string{}
	}
	return res
}

func (p *cloudflare) setRecord(ctx context.Context, c *Client, token, zoneID string, r Request, typ, ip string) Result {
	q := url.Values{"type": {typ}, "name": {r.Hostname}}
	env, res := p.call(ctx, c, token, http.MethodGet, "/zones/"+zoneID+"/dns_records?"+q.Encode(), nil)
	if res.Class != ClassOK {
		return res
	}
	var recs []cfRecord
	_ = json.Unmarshal(env.Result, &recs)
	ttl := optInt(r.Options, "ttl", 0)
	proxied := optString(r.Options, "proxied", "keep")
	body := map[string]any{"content": ip}
	if ttl > 0 {
		body["ttl"] = ttl
	}
	if proxied != "keep" {
		body["proxied"] = proxied == "on"
	}
	if len(recs) == 0 {
		if !optBool(r.Options, "create_missing") {
			return Result{Class: ClassEntry, Code: "nohost",
				Message: fmt.Sprintf("Cloudflare: Es gibt keinen %s-Eintrag für %s.", typ, r.Hostname)}
		}
		body["type"], body["name"] = typ, r.Hostname
		if ttl == 0 {
			body["ttl"] = 1
		}
		if _, res := p.call(ctx, c, token, http.MethodPost, "/zones/"+zoneID+"/dns_records", body); res.Class != ClassOK {
			return res
		}
		return Result{Class: ClassOK, Code: "good"}
	}
	rec := recs[0]
	if rec.Content == ip && (ttl == 0 || rec.TTL == ttl) && (proxied == "keep" || rec.Proxied == (proxied == "on")) {
		return Result{Class: ClassOK, Code: "nochg"}
	}
	if _, res := p.call(ctx, c, token, http.MethodPatch, "/zones/"+zoneID+"/dns_records/"+rec.ID, body); res.Class != ClassOK {
		return res
	}
	return Result{Class: ClassOK, Code: "good"}
}

func (p *cloudflare) Test(ctx context.Context, c *Client, r Request) TestResult {
	env, res := p.call(ctx, c, r.Secrets["token"], http.MethodGet, "/zones?per_page=50", nil)
	if res.Class != ClassOK {
		return testFailed(res)
	}
	return testOK(fmt.Sprintf("Token gültig, %d Zonen sichtbar.", env.ResultInfo.TotalCount))
}

// ---------------------------------------------------------------- Hetzner (Cloud API)

// Hetzner Cloud DNS: https://docs.hetzner.cloud/reference/cloud#zones – zones and RRSets;
// the old dns.hetzner.com API is not supported.
type hetzner struct{ base string }

func newHetzner(b Bases) Provider {
	return &hetzner{base: b.get("hetzner", "https://api.hetzner.cloud/v1")}
}

func (p *hetzner) Info() Info {
	return Info{ID: "hetzner", Name: "Hetzner DNS", Families: bothFams, IPVersions: allVersions,
		CanCreate: true, CanTest: true,
		Help:          "API-Token (Lesen & Schreiben) aus dem Projekt der Hetzner Console, in dem die Zone liegt.",
		DocsURL:       "https://docs.hetzner.cloud/reference/cloud#zones",
		AccountFields: []Field{{Key: "token", Label: "API-Token", Type: "string", Secret: true, Required: true}},
		EntryFields: []Field{
			{Key: "zone", Label: "Zone", Type: "string", Help: "Leer lassen, um die Zone aus dem Hostnamen zu ermitteln."},
			{Key: "ttl", Label: "TTL beim Anlegen", Type: "int", Default: 0, Min: intp(0), Max: intp(86400),
				Help: "0 = Standard der Zone. Gilt nur für neu angelegte Einträge."},
			{Key: "create_missing", Label: "Eintrag anlegen, falls er fehlt", Type: "bool", Default: false},
		}}
}

func (p *hetzner) call(ctx context.Context, c *Client, token, method, path string, body any) (*response, Result) {
	resp, err := jsonRequest(ctx, c, method, p.base+path, map[string]string{"Authorization": "Bearer " + token}, body)
	if err != nil {
		return nil, netError(err)
	}
	if resp.Status >= 200 && resp.Status < 300 {
		return resp, Result{Class: ClassOK}
	}
	res := httpStatusResult(resp)
	var e struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal([]byte(resp.Body), &e) == nil && e.Error.Message != "" && res.Class != ClassAuth {
		res.Message = "Hetzner: " + e.Error.Message
	}
	return resp, res
}

func (p *hetzner) findZone(ctx context.Context, c *Client, token, host, zone string) (string, Result) {
	cands := zoneCandidates(host)
	if zone != "" {
		cands = []string{zone}
	}
	for _, z := range cands {
		resp, res := p.call(ctx, c, token, http.MethodGet, "/zones?"+url.Values{"name": {z}}.Encode(), nil)
		if res.Class != ClassOK {
			return "", res
		}
		var out struct {
			Zones []struct {
				Name string `json:"name"`
			} `json:"zones"`
		}
		_ = json.Unmarshal([]byte(resp.Body), &out)
		if len(out.Zones) > 0 {
			return out.Zones[0].Name, Result{Class: ClassOK}
		}
	}
	return "", Result{Class: ClassEntry, Code: "nohost", Message: "Hetzner: Keine passende Zone gefunden."}
}

func (p *hetzner) Update(ctx context.Context, c *Client, r Request) Result {
	token := r.Secrets["token"]
	zone := optString(r.Options, "zone", "")
	state := map[string]string{"zone_name": r.State["zone_name"]}
	if state["zone_name"] == "" || (zone != "" && zone != state["zone_name"]) {
		name, res := p.findZone(ctx, c, token, r.Hostname, zone)
		if res.Class != ClassOK {
			return res
		}
		state["zone_name"] = name
	}
	rel, ok := relativeName(r.Hostname, state["zone_name"])
	if !ok {
		return Result{Class: ClassEntry, Code: "config", Message: "Der Hostname liegt nicht in der Zone " + state["zone_name"] + "."}
	}
	var results []Result
	for _, f := range []struct{ fam, ip string }{{"ipv4", r.IPv4}, {"ipv6", r.IPv6}} {
		if f.ip == "" {
			continue
		}
		results = append(results, p.setRRSet(ctx, c, token, state["zone_name"], rel, familyType(f.fam), f.ip, r.Options))
		if results[len(results)-1].Class != ClassOK {
			break
		}
	}
	return combine(results, state)
}

func (p *hetzner) setRRSet(ctx context.Context, c *Client, token, zone, rel, typ, ip string, opts map[string]any) Result {
	path := "/zones/" + url.PathEscape(zone) + "/rrsets/" + url.PathEscape(rel) + "/" + typ
	resp, res := p.call(ctx, c, token, http.MethodGet, path, nil)
	switch {
	case res.Class == ClassOK:
		var out struct {
			RRSet struct {
				Records []struct {
					Value string `json:"value"`
				} `json:"records"`
			} `json:"rrset"`
		}
		_ = json.Unmarshal([]byte(resp.Body), &out)
		if len(out.RRSet.Records) == 1 && out.RRSet.Records[0].Value == ip {
			return Result{Class: ClassOK, Code: "nochg"}
		}
		body := map[string]any{"records": []map[string]string{{"value": ip}}}
		if _, res := p.call(ctx, c, token, http.MethodPost, path+"/actions/set_records", body); res.Class != ClassOK {
			return res
		}
		return Result{Class: ClassOK, Code: "good"}
	case res.Code == "nohost": // 404: the RRSet does not exist
		if !optBool(opts, "create_missing") {
			return Result{Class: ClassEntry, Code: "nohost", Message: fmt.Sprintf("Hetzner: Es gibt keinen %s-Eintrag für %s.", typ, rel)}
		}
		body := map[string]any{"name": rel, "type": typ, "records": []map[string]string{{"value": ip}}}
		if ttl := optInt(opts, "ttl", 0); ttl > 0 {
			body["ttl"] = ttl
		}
		if _, res := p.call(ctx, c, token, http.MethodPost, "/zones/"+url.PathEscape(zone)+"/rrsets", body); res.Class != ClassOK {
			return res
		}
		return Result{Class: ClassOK, Code: "good"}
	}
	return res
}

func (p *hetzner) Test(ctx context.Context, c *Client, r Request) TestResult {
	resp, res := p.call(ctx, c, r.Secrets["token"], http.MethodGet, "/zones?per_page=50", nil)
	if res.Class != ClassOK {
		return testFailed(res)
	}
	var out struct {
		Meta struct {
			Pagination struct {
				TotalEntries int `json:"total_entries"`
			} `json:"pagination"`
		} `json:"meta"`
	}
	_ = json.Unmarshal([]byte(resp.Body), &out)
	return testOK(fmt.Sprintf("Token gültig, %d Zonen sichtbar.", out.Meta.Pagination.TotalEntries))
}

// ---------------------------------------------------------------- IONOS

// IONOS Hosting DNS API: https://developer.hosting.ionos.de/docs/dns – POST /dns/v1/dyndns
// creates an update URL for the given domains. One DynDNS configuration per API key
// (a new one replaces the previous), so an IONOS account serves one entry.
type ionos struct{ base string }

func newIONOS(b Bases) Provider { return &ionos{base: b.get("ionos", "https://api.hosting.ionos.com")} }

func (p *ionos) Info() Info {
	return Info{ID: "ionos", Name: "IONOS", Families: bothFams, IPVersions: allVersions, Combined: true,
		CanTest: true, MaxEntries: 1,
		Help:    "API-Schlüssel im Format „Präfix.Geheimnis“ aus dem IONOS-Entwicklerportal. Pro Schlüssel ist eine DynDNS-Konfiguration möglich: für jeden Hostnamen ein eigenes Konto anlegen.",
		DocsURL: "https://developer.hosting.ionos.de/docs/dns",
		AccountFields: []Field{{Key: "api_key", Label: "API-Schlüssel", Type: "string", Secret: true, Required: true,
			Placeholder: "präfix.geheimnis"}}}
}

func (p *ionos) createURL(ctx context.Context, c *Client, key, host string) (string, Result) {
	body := map[string]any{"domains": []string{host}, "description": "PK95 DynDNS"}
	resp, err := jsonRequest(ctx, c, http.MethodPost, p.base+"/dns/v1/dyndns", map[string]string{"X-API-Key": key}, body)
	if err != nil {
		return "", netError(err)
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return "", httpStatusResult(resp)
	}
	var out struct {
		UpdateURL string `json:"updateUrl"`
	}
	if json.Unmarshal([]byte(resp.Body), &out) != nil || !strings.HasPrefix(out.UpdateURL, "https://") {
		return "", Result{Class: ClassTransient, Code: "unknown", Message: "IONOS hat keine Update-Adresse geliefert."}
	}
	return out.UpdateURL, Result{Class: ClassOK}
}

func (p *ionos) Update(ctx context.Context, c *Client, r Request) Result {
	updateURL := r.State["update_url"]
	if r.State["host"] != r.Hostname {
		updateURL = ""
	}
	for attempt := 0; attempt < 2; attempt++ {
		if updateURL == "" {
			u, res := p.createURL(ctx, c, r.Secrets["api_key"], r.Hostname)
			if res.Class != ClassOK {
				return res
			}
			updateURL = u
		}
		state := map[string]string{"update_url": updateURL, "host": r.Hostname}
		u, err := url.Parse(updateURL)
		if err != nil {
			updateURL = ""
			continue
		}
		q := u.Query()
		if r.IPv4 != "" {
			q.Set("ipv4", r.IPv4)
		}
		if r.IPv6 != "" {
			q.Set("ipv6", r.IPv6)
		}
		u.RawQuery = q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return Result{Class: ClassEntry, Code: "config", Message: "Ungültige Update-Adresse."}
		}
		resp, err := c.do(req)
		if err != nil {
			res := netError(err)
			res.State = state
			return res
		}
		if resp.Status >= 200 && resp.Status < 300 {
			return Result{Class: ClassOK, Code: "good", Message: Message("good"), State: state}
		}
		if resp.Status == http.StatusUnauthorized || resp.Status == http.StatusForbidden || resp.Status == http.StatusNotFound {
			updateURL = "" // the URL was replaced or revoked: create a new one once
			continue
		}
		res := httpStatusResult(resp)
		res.State = state
		return res
	}
	return Result{Class: ClassTransient, Code: "unknown", Message: "IONOS lehnt die Update-Adresse ab.", State: map[string]string{}}
}

func (p *ionos) Test(ctx context.Context, c *Client, r Request) TestResult {
	resp, err := jsonRequest(ctx, c, http.MethodGet, p.base+"/dns/v1/zones", map[string]string{"X-API-Key": r.Secrets["api_key"]}, nil)
	if err != nil {
		return testFailed(netError(err))
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return testFailed(httpStatusResult(resp))
	}
	var zones []json.RawMessage
	_ = json.Unmarshal([]byte(resp.Body), &zones)
	return testOK(fmt.Sprintf("API-Schlüssel gültig, %d Zonen sichtbar.", len(zones)))
}

// ---------------------------------------------------------------- generic URL

type genericURL struct{}

func newGenericURL() Provider { return &genericURL{} }

func (p *genericURL) Info() Info {
	return Info{ID: "url", Name: "Generisch (URL)", Families: bothFams, IPVersions: allVersions, Combined: true,
		Help: "Ruft eine beliebige Adresse auf. Platzhalter: {hostname}, {ipv4}, {ipv6}, {username}, {password}.",
		AccountFields: []Field{
			{Key: "url", Label: "Adresse", Type: "url", Secret: true, Required: true,
				Placeholder: "https://dyndns.example.com/update?host={hostname}&ip={ipv4}&ip6={ipv6}"},
			{Key: "method", Label: "Methode", Type: "select", Default: "GET",
				Options: []Option{{Value: "GET", Label: "GET"}, {Value: "POST", Label: "POST"}}},
			{Key: "body", Label: "Inhalt (POST)", Type: "text", Secret: true},
			{Key: "content_type", Label: "Content-Type (POST)", Type: "string", Placeholder: "application/json"},
			{Key: "username", Label: "Benutzername", Type: "string", Help: "Für {username}; mit Passwort auch als Basic-Auth."},
			{Key: "password", Label: "Passwort", Type: "string", Secret: true},
			{Key: "success_pattern", Label: "Erfolg, wenn die Antwort passt (regulärer Ausdruck)", Type: "regex",
				Help: "Leer = jede Antwort mit Status 2xx gilt als Erfolg."},
		}}
}

func (p *genericURL) Test(context.Context, *Client, Request) TestResult { return notTestable() }

func (p *genericURL) Update(ctx context.Context, c *Client, r Request) Result {
	user, pass := r.Config["username"], r.Secrets["password"]
	esc := strings.NewReplacer("{hostname}", url.QueryEscape(r.Hostname), "{ipv4}", url.QueryEscape(r.IPv4),
		"{ipv6}", url.QueryEscape(r.IPv6), "{username}", url.QueryEscape(user), "{password}", url.QueryEscape(pass))
	raw := strings.NewReplacer("{hostname}", r.Hostname, "{ipv4}", r.IPv4, "{ipv6}", r.IPv6,
		"{username}", user, "{password}", pass)
	target := esc.Replace(r.Secrets["url"])
	if msg := checkURL(target); msg != "" {
		return Result{Class: ClassEntry, Code: "config", Message: msg}
	}
	method := r.Config["method"]
	if method == "" {
		method = http.MethodGet
	}
	var req *http.Request
	var err error
	if method == http.MethodPost {
		req, err = http.NewRequestWithContext(ctx, method, target, strings.NewReader(raw.Replace(r.Secrets["body"])))
		if err == nil {
			ct := r.Config["content_type"]
			if ct == "" {
				ct = "application/x-www-form-urlencoded"
			}
			req.Header.Set("Content-Type", ct)
		}
	} else {
		req, err = http.NewRequestWithContext(ctx, method, target, nil)
	}
	if err != nil {
		return Result{Class: ClassEntry, Code: "config", Message: "Ungültige Adresse."}
	}
	if user != "" && pass != "" {
		req.SetBasicAuth(user, pass)
	}
	resp, err := c.do(req)
	if err != nil {
		return netError(err)
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return httpStatusResult(resp)
	}
	if pat := r.Config["success_pattern"]; pat != "" {
		re, err := regexp.Compile(pat)
		if err != nil {
			return Result{Class: ClassEntry, Code: "config", Message: "Der reguläre Ausdruck ist ungültig."}
		}
		if !re.MatchString(resp.Body) {
			return Result{Class: ClassTransient, Code: "unknown", Message: Message("unknown") + " " + Snippet(resp.Body)}
		}
	}
	return Result{Class: ClassOK, Code: "good", Message: Message("good")}
}
