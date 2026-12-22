package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

type recorded struct {
	Method, Path string
	Q            url.Values
	User, Pass   string
	HasBasic     bool
	Header       http.Header
	Body         string
}

type mock struct {
	srv    *httptest.Server
	mu     sync.Mutex
	reqs   []recorded
	handle func(w http.ResponseWriter, r recorded)
}

func newMock(t *testing.T, tls bool, handle func(w http.ResponseWriter, r recorded)) *mock {
	m := &mock{handle: handle}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		u, p, ok := r.BasicAuth()
		rec := recorded{Method: r.Method, Path: r.URL.Path, Q: r.URL.Query(), User: u, Pass: p, HasBasic: ok,
			Header: r.Header.Clone(), Body: string(b)}
		m.mu.Lock()
		m.reqs = append(m.reqs, rec)
		m.mu.Unlock()
		m.handle(w, rec)
	})
	if tls {
		m.srv = httptest.NewTLSServer(h)
	} else {
		m.srv = httptest.NewServer(h)
	}
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mock) client() *Client {
	c := NewClient("PK95-DynDNS/test")
	if m.srv.TLS != nil {
		c.HTTP.Transport = m.srv.Client().Transport
	}
	return c
}

func (m *mock) requests() []recorded {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]recorded(nil), m.reqs...)
}

func text(body string) func(http.ResponseWriter, recorded) {
	return func(w http.ResponseWriter, _ recorded) { fmt.Fprint(w, body) }
}

var ctx = context.Background()

func TestParseDynDNS2(t *testing.T) {
	cases := []struct {
		status int
		body   string
		class  Class
		code   string
	}{
		{200, "good 203.0.113.10", ClassOK, "good"},
		{200, "nochg 203.0.113.10\n", ClassOK, "nochg"},
		{200, "\n  good\n", ClassOK, "good"},
		{200, "badauth", ClassAuth, "badauth"},
		{401, "badauth", ClassAuth, "badauth"},
		{200, "nohost", ClassEntry, "nohost"},
		{200, "notfqdn", ClassEntry, "notfqdn"},
		{200, "numhost", ClassEntry, "numhost"},
		{200, "!yours", ClassEntry, "notyours"},
		{200, "abuse", ClassAbuse, "abuse"},
		{200, "badagent", ClassAbuse, "badagent"},
		{200, "!donator", ClassAbuse, "notdonator"},
		{200, "911", ClassTransient, "911"},
		{200, "dnserr", ClassTransient, "dnserr"},
		{500, "", ClassTransient, "http_500"},
		{429, "", ClassTransient, "http_429"},
		{403, "", ClassAuth, "badauth"},
		{404, "", ClassEntry, "nohost"},
		{400, "nope", ClassEntry, "config"},
		{200, "<html>maintenance</html>", ClassTransient, "unknown"},
	}
	for _, c := range cases {
		r := parseDynDNS2(&response{Status: c.status, Body: c.body})
		if r.Class != c.class || r.Code != c.code {
			t.Errorf("%d %q → %s/%s, want %s/%s", c.status, c.body, r.Class, r.Code, c.class, c.code)
		}
	}
	if r := parseDynDNS2(&response{Status: 200, Body: "911"}); r.RetryAfter < 30*time.Minute {
		t.Errorf("911 must wait at least 30 min, got %v", r.RetryAfter)
	}
	if r := parseDynDNS2(&response{Status: 200, Body: "911", RetryAfter: 2 * time.Hour}); r.RetryAfter != 2*time.Hour {
		t.Errorf("Retry-After ignored: %v", r.RetryAfter)
	}
}

func TestDynDNS2Providers(t *testing.T) {
	cases := []struct {
		id, path   string
		cfg        map[string]string
		wantUser   string
		wantParams map[string]string
	}{
		{"spdyn", "/nic/update", map[string]string{}, "home.example.com",
			map[string]string{"hostname": "home.example.com", "myip": "203.0.113.10,2001:db8::10"}},
		{"strato", "/nic/update", map[string]string{"username": "example.com"}, "example.com",
			map[string]string{"myip": "203.0.113.10,2001:db8::10"}},
		{"noip", "/nic/update", map[string]string{"username": "user1"}, "user1",
			map[string]string{"myip": "203.0.113.10,2001:db8::10"}},
		{"dynu", "/nic/update", map[string]string{"username": "user1"}, "user1",
			map[string]string{"myip": "203.0.113.10", "myipv6": "2001:db8::10"}},
		{"allinkl", "/", map[string]string{"username": "dyn123"}, "dyn123",
			map[string]string{"myip": "203.0.113.10", "myip6": "2001:db8::10"}},
	}
	for _, c := range cases {
		t.Run(c.id, func(t *testing.T) {
			m := newMock(t, false, text("good 203.0.113.10"))
			p := ByID(Registry(Bases{c.id: m.srv.URL}))[c.id]
			res := p.Update(ctx, m.client(), Request{Hostname: "home.example.com", IPv4: "203.0.113.10",
				IPv6: "2001:db8::10", Config: c.cfg, Secrets: map[string]string{"password": "pw-123456"}})
			if res.Class != ClassOK || res.Code != "good" {
				t.Fatalf("result %+v", res)
			}
			reqs := m.requests()
			if len(reqs) != 1 {
				t.Fatalf("%d requests", len(reqs))
			}
			r := reqs[0]
			if r.Path != c.path || !r.HasBasic || r.User != c.wantUser || r.Pass != "pw-123456" {
				t.Errorf("request %s user=%q pass=%q", r.Path, r.User, r.Pass)
			}
			for k, v := range c.wantParams {
				if r.Q.Get(k) != v {
					t.Errorf("param %s = %q, want %q", k, r.Q.Get(k), v)
				}
			}
			if ua := r.Header.Get("User-Agent"); !strings.HasPrefix(ua, "PK95-DynDNS/") {
				t.Errorf("User-Agent %q", ua)
			}
		})
	}
}

func TestGenericDynDNS2Separate(t *testing.T) {
	m := newMock(t, false, text("nochg"))
	p := newGenericDynDNS2()
	res := p.Update(ctx, m.client(), Request{Hostname: "home.example.com", IPv4: "203.0.113.10", IPv6: "2001:db8::10",
		Config:  map[string]string{"server": m.srv.URL + "/nic/update", "username": "u", "ipv6_param": "separate"},
		Secrets: map[string]string{"password": "pw-123456"}})
	if res.Class != ClassOK || res.Code != "nochg" {
		t.Fatalf("%+v", res)
	}
	reqs := m.requests()
	if len(reqs) != 2 || reqs[0].Q.Get("myip") != "203.0.113.10" || reqs[1].Q.Get("myip") != "2001:db8::10" {
		t.Fatalf("requests %+v", reqs)
	}
	// IPv4 only: one request with the IPv4 address.
	m2 := newMock(t, false, text("good"))
	p.Update(ctx, m2.client(), Request{Hostname: "home.example.com", IPv4: "203.0.113.10",
		Config: map[string]string{"server": m2.srv.URL + "/nic/update", "username": "u"}, Secrets: map[string]string{"password": "x"}})
	if r := m2.requests(); len(r) != 1 || r[0].Q.Get("myip") != "203.0.113.10" {
		t.Fatalf("ipv4 only: %+v", r)
	}
}

func TestIPv64(t *testing.T) {
	m := newMock(t, false, func(w http.ResponseWriter, r recorded) {
		if r.Header.Get("Authorization") != "Bearer key-123456" {
			w.WriteHeader(401)
			fmt.Fprint(w, "badauth")
			return
		}
		fmt.Fprint(w, "good")
	})
	p := newIPv64(Bases{"ipv64": m.srv.URL})
	res := p.Update(ctx, m.client(), Request{Hostname: "home.example.com", IPv4: "203.0.113.10", IPv6: "2001:db8::10",
		Secrets: map[string]string{"key": "key-123456"}})
	if res.Class != ClassOK {
		t.Fatalf("%+v", res)
	}
	r := m.requests()[0]
	if r.Path != "/nic/update" || r.Q.Get("domain") != "home.example.com" || r.Q.Get("ip") != "203.0.113.10" ||
		r.Q.Get("ip6") != "2001:db8::10" || r.Q.Has("key") {
		t.Errorf("request %+v", r)
	}
	res = p.Update(ctx, m.client(), Request{Hostname: "home.example.com", IPv4: "203.0.113.10", Secrets: map[string]string{"key": "wrong"}})
	if res.Class != ClassAuth {
		t.Errorf("wrong key: %+v", res)
	}
	m2 := newMock(t, false, text("fail"))
	res = newIPv64(Bases{"ipv64": m2.srv.URL}).Update(ctx, m2.client(), Request{Hostname: "h.example.com", IPv4: "203.0.113.10"})
	if res.Class != ClassTransient || res.Code != "fail" {
		t.Errorf("fail: %+v", res)
	}
}

func TestDuckDNS(t *testing.T) {
	m := newMock(t, false, text("OK\n203.0.113.10\n2001:db8::10\nNOCHANGE"))
	p := newDuckDNS(Bases{"duckdns": m.srv.URL})
	res := p.Update(ctx, m.client(), Request{Hostname: "home.duckdns.org", IPv4: "203.0.113.10", IPv6: "2001:db8::10",
		Secrets: map[string]string{"token": "tok-123456"}})
	if res.Class != ClassOK || res.Code != "nochg" {
		t.Fatalf("%+v", res)
	}
	r := m.requests()[0]
	if r.Q.Get("domains") != "home" || r.Q.Get("token") != "tok-123456" || r.Q.Get("ipv6") != "2001:db8::10" {
		t.Errorf("request %+v", r.Q)
	}
	m2 := newMock(t, false, text("KO"))
	if res := newDuckDNS(Bases{"duckdns": m2.srv.URL}).Update(ctx, m2.client(),
		Request{Hostname: "home.duckdns.org", IPv4: "203.0.113.10"}); res.Class != ClassAuth {
		t.Errorf("KO: %+v", res)
	}
	if res := p.Update(ctx, m.client(), Request{Hostname: "home.example.com", IPv4: "203.0.113.10"}); res.Class != ClassEntry {
		t.Errorf("foreign host: %+v", res)
	}
}

func TestDesecPreserve(t *testing.T) {
	m := newMock(t, false, text("good"))
	p := newDesec(Bases{"desec": m.srv.URL})
	res := p.Update(ctx, m.client(), Request{Hostname: "home.example.com", IPv4: "203.0.113.10",
		Secrets: map[string]string{"token": "tok-123456"}})
	if res.Class != ClassOK {
		t.Fatalf("%+v", res)
	}
	r := m.requests()[0]
	if r.Q.Get("myipv4") != "203.0.113.10" || r.Q.Get("myipv6") != "preserve" || r.User != "home.example.com" || r.Pass != "tok-123456" {
		t.Errorf("request %+v user=%s", r.Q, r.User)
	}
}

func cfJSON(w http.ResponseWriter, status int, result any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"success": status < 300, "errors": []any{}, "result": result,
		"result_info": map[string]int{"total_count": 1}})
}

func TestCloudflare(t *testing.T) {
	content := "203.0.113.9"
	var records []map[string]any
	reset := func() {
		records = []map[string]any{{"id": "r1", "type": "A", "name": "home.example.com", "content": content, "ttl": 1, "proxied": false}}
	}
	reset()
	m := newMock(t, false, func(w http.ResponseWriter, r recorded) {
		if r.Header.Get("Authorization") != "Bearer cf-token-1" {
			w.WriteHeader(403)
			fmt.Fprint(w, `{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`)
			return
		}
		switch {
		case r.Method == "GET" && r.Path == "/zones":
			if r.Q.Get("name") == "example.com" {
				cfJSON(w, 200, []map[string]string{{"id": "z1", "name": "example.com"}})
			} else {
				cfJSON(w, 200, []any{})
			}
		case r.Method == "GET" && r.Path == "/zones/z1/dns_records":
			if r.Q.Get("type") == "A" {
				cfJSON(w, 200, records)
			} else {
				cfJSON(w, 200, []any{})
			}
		case r.Method == "PATCH" && r.Path == "/zones/z1/dns_records/r1":
			var b map[string]any
			_ = json.Unmarshal([]byte(r.Body), &b)
			records[0]["content"] = b["content"]
			cfJSON(w, 200, records[0])
		case r.Method == "POST" && r.Path == "/zones/z1/dns_records":
			cfJSON(w, 200, map[string]string{"id": "r2"})
		default:
			w.WriteHeader(404)
		}
	})
	p := newCloudflare(Bases{"cloudflare": m.srv.URL})
	c := m.client()
	req := Request{Hostname: "home.example.com", IPv4: "203.0.113.10", Secrets: map[string]string{"token": "cf-token-1"},
		Options: map[string]any{"proxied": "keep", "ttl": float64(0)}}
	res := p.Update(ctx, c, req)
	if res.Class != ClassOK || res.Code != "good" || res.State["zone_id"] != "z1" {
		t.Fatalf("update: %+v", res)
	}
	// Second update with the cached zone and the same content: no PATCH.
	req.State = res.State
	n := len(m.requests())
	res = p.Update(ctx, c, req)
	if res.Code != "nochg" {
		t.Fatalf("nochg: %+v", res)
	}
	for _, r := range m.requests()[n:] {
		if r.Method == "PATCH" || r.Path == "/zones" {
			t.Errorf("unexpected %s %s", r.Method, r.Path)
		}
	}
	// AAAA missing: blocked without create_missing, created with it.
	req6 := Request{Hostname: "home.example.com", IPv6: "2001:db8::10", Secrets: req.Secrets, State: req.State,
		Options: map[string]any{}}
	if res := p.Update(ctx, c, req6); res.Class != ClassEntry || res.Code != "nohost" {
		t.Errorf("missing AAAA: %+v", res)
	}
	req6.Options = map[string]any{"create_missing": true}
	if res := p.Update(ctx, c, req6); res.Class != ClassOK || res.Code != "good" {
		t.Errorf("create AAAA: %+v", res)
	}
	// Bad token.
	req.Secrets = map[string]string{"token": "wrong"}
	if res := p.Update(ctx, c, req); res.Class != ClassAuth {
		t.Errorf("bad token: %+v", res)
	}
	if tr := p.Test(ctx, c, Request{Secrets: map[string]string{"token": "cf-token-1"}}); tr.OK == nil || !*tr.OK {
		t.Errorf("test: %+v", tr)
	}
}

func TestHetzner(t *testing.T) {
	values := map[string]string{"A": "203.0.113.9"}
	m := newMock(t, false, func(w http.ResponseWriter, r recorded) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer hz-token-1" {
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error":{"code":"unauthorized","message":"unable to authenticate"}}`)
			return
		}
		switch {
		case r.Method == "GET" && r.Path == "/zones":
			if r.Q.Get("name") == "example.com" {
				fmt.Fprint(w, `{"zones":[{"id":1,"name":"example.com"}]}`)
			} else {
				fmt.Fprint(w, `{"zones":[]}`)
			}
		case r.Method == "GET" && strings.HasPrefix(r.Path, "/zones/example.com/rrsets/home/"):
			typ := strings.TrimPrefix(r.Path, "/zones/example.com/rrsets/home/")
			if v, ok := values[typ]; ok {
				fmt.Fprintf(w, `{"rrset":{"name":"home","type":"%s","records":[{"value":"%s"}]}}`, typ, v)
				return
			}
			w.WriteHeader(404)
			fmt.Fprint(w, `{"error":{"code":"not_found","message":"rrset not found"}}`)
		case r.Method == "POST" && r.Path == "/zones/example.com/rrsets/home/A/actions/set_records":
			values["A"] = "203.0.113.10"
			w.WriteHeader(201)
			fmt.Fprint(w, `{"action":{"id":1}}`)
		case r.Method == "POST" && r.Path == "/zones/example.com/rrsets":
			values["AAAA"] = "2001:db8::10"
			w.WriteHeader(201)
			fmt.Fprint(w, `{"rrset":{}}`)
		default:
			w.WriteHeader(404)
		}
	})
	p := newHetzner(Bases{"hetzner": m.srv.URL})
	c := m.client()
	sec := map[string]string{"token": "hz-token-1"}
	res := p.Update(ctx, c, Request{Hostname: "home.example.com", IPv4: "203.0.113.10", Secrets: sec, Options: map[string]any{}})
	if res.Class != ClassOK || res.Code != "good" || res.State["zone_name"] != "example.com" {
		t.Fatalf("set: %+v", res)
	}
	res = p.Update(ctx, c, Request{Hostname: "home.example.com", IPv4: "203.0.113.10", Secrets: sec, State: res.State})
	if res.Code != "nochg" {
		t.Fatalf("nochg: %+v", res)
	}
	if res := p.Update(ctx, c, Request{Hostname: "home.example.com", IPv6: "2001:db8::10", Secrets: sec}); res.Class != ClassEntry {
		t.Fatalf("missing AAAA: %+v", res)
	}
	res = p.Update(ctx, c, Request{Hostname: "home.example.com", IPv6: "2001:db8::10", Secrets: sec,
		Options: map[string]any{"create_missing": true}})
	if res.Class != ClassOK || res.Code != "good" {
		t.Fatalf("create AAAA: %+v", res)
	}
	if res := p.Update(ctx, c, Request{Hostname: "home.example.com", IPv4: "203.0.113.10", Secrets: map[string]string{"token": "x"}}); res.Class != ClassAuth {
		t.Fatalf("bad token: %+v", res)
	}
}

func TestIONOS(t *testing.T) {
	var m *mock
	creates := 0
	valid := ""
	m = newMock(t, true, func(w http.ResponseWriter, r recorded) {
		switch {
		case r.Method == "POST" && r.Path == "/dns/v1/dyndns":
			if r.Header.Get("X-API-Key") != "pre.secret" {
				w.WriteHeader(401)
				return
			}
			creates++
			valid = fmt.Sprintf("q%d", creates)
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"bulkId":"b","updateUrl":"%s/upd?q=%s"}`, m.srv.URL, valid)
		case r.Method == "GET" && r.Path == "/upd":
			if r.Q.Get("q") != valid {
				w.WriteHeader(404)
				return
			}
			w.WriteHeader(200)
		default:
			w.WriteHeader(404)
		}
	})
	p := newIONOS(Bases{"ionos": m.srv.URL})
	c := m.client()
	req := Request{Hostname: "home.example.com", IPv4: "203.0.113.10", Secrets: map[string]string{"api_key": "pre.secret"}}
	res := p.Update(ctx, c, req)
	if res.Class != ClassOK || creates != 1 || res.State["update_url"] == "" {
		t.Fatalf("first: %+v creates=%d", res, creates)
	}
	last := m.requests()[len(m.requests())-1]
	if last.Q.Get("ipv4") != "203.0.113.10" {
		t.Errorf("update query %v", last.Q)
	}
	req.State = res.State
	res = p.Update(ctx, c, req)
	if res.Class != ClassOK || creates != 1 {
		t.Fatalf("reuse: %+v creates=%d", res, creates)
	}
	valid = "revoked"
	res = p.Update(ctx, c, req)
	if res.Class != ClassOK || creates != 2 {
		t.Fatalf("recreate: %+v creates=%d", res, creates)
	}
}

func TestGenericURL(t *testing.T) {
	m := newMock(t, false, text("status=OK"))
	p := newGenericURL()
	cfg := map[string]string{"method": "POST", "success_pattern": "status=OK", "username": "u"}
	sec := map[string]string{"url": m.srv.URL + "/u?h={hostname}&ip={ipv4}&k={password}", "password": "p&w 1",
		"body": `{"host":"{hostname}","ip6":"{ipv6}"}`}
	res := p.Update(ctx, m.client(), Request{Hostname: "home.example.com", IPv4: "203.0.113.10", IPv6: "2001:db8::10",
		Config: cfg, Secrets: sec})
	if res.Class != ClassOK {
		t.Fatalf("%+v", res)
	}
	r := m.requests()[0]
	if r.Method != "POST" || r.Q.Get("h") != "home.example.com" || r.Q.Get("k") != "p&w 1" ||
		r.Body != `{"host":"home.example.com","ip6":"2001:db8::10"}` {
		t.Errorf("request %+v", r)
	}
	cfg["success_pattern"] = "^never$"
	if res := p.Update(ctx, m.client(), Request{Hostname: "h.example.com", IPv4: "203.0.113.10", Config: cfg, Secrets: sec}); res.Class != ClassTransient {
		t.Errorf("pattern mismatch: %+v", res)
	}
	sec2 := map[string]string{"url": "http://dyndns.example.com/u?ip={ipv4}"}
	if res := p.Update(ctx, m.client(), Request{Hostname: "h.example.com", IPv4: "203.0.113.10", Secrets: sec2}); res.Class != ClassEntry {
		t.Errorf("plain http to the internet: %+v", res)
	}
}

func TestTransportErrorsHideURL(t *testing.T) {
	c := NewClient("x")
	c.HTTP.Timeout = 200 * time.Millisecond
	p := newDuckDNS(Bases{"duckdns": "http://127.0.0.1:1"}) // nothing listens
	res := p.Update(ctx, c, Request{Hostname: "h.duckdns.org", IPv4: "203.0.113.10", Secrets: map[string]string{"token": "tok-secret-9"}})
	if res.Class != ClassTransient || strings.Contains(res.Message, "tok-secret-9") {
		t.Fatalf("%+v", res)
	}
}

func TestValidate(t *testing.T) {
	info := newCloudflare(nil).Info()
	if errs := ValidateAccount(info, map[string]string{}, map[string]*string{}, nil); errs["secrets.token"] == "" {
		t.Errorf("missing token not reported: %v", errs)
	}
	tok := "abc"
	if errs := ValidateAccount(info, map[string]string{"x": "1"}, map[string]*string{"token": &tok}, nil); errs["config.x"] == "" {
		t.Errorf("unknown field not reported: %v", errs)
	}
	// Update without the secret keeps the stored one.
	if errs := ValidateAccount(info, nil, map[string]*string{}, map[string]bool{"token": true}); len(errs) != 0 {
		t.Errorf("stored secret not accepted: %v", errs)
	}
	opts, errs := ValidateOptions(info, map[string]any{"ttl": float64(300), "zone": "Example.COM.", "proxied": "on"})
	if len(errs) != 0 || opts["ttl"] != 300 || opts["zone"] != "example.com" || opts["create_missing"] != false {
		t.Errorf("options %v %v", opts, errs)
	}
	if _, errs := ValidateOptions(info, map[string]any{"ttl": float64(-1), "proxied": "maybe", "foo": 1.0}); errs["options.ttl"] == "" ||
		errs["options.proxied"] == "" || errs["options.foo"] == "" {
		t.Errorf("bad options accepted: %v", errs)
	}
	gen := newGenericDynDNS2().Info()
	pw := "x"
	if errs := ValidateAccount(gen, map[string]string{"server": "http://dyndns.example.com/nic/update", "username": "u"},
		map[string]*string{"password": &pw}, nil); errs["config.server"] == "" {
		t.Errorf("plain http accepted: %v", errs)
	}
	if errs := ValidateAccount(gen, map[string]string{"server": "http://192.168.1.1/nic/update", "username": "u"},
		map[string]*string{"password": &pw}, nil); len(errs) != 0 {
		t.Errorf("LAN http refused: %v", errs)
	}
	urlInfo := newGenericURL().Info()
	u := "https://dyndns.example.com/?ip={ipv4}"
	if errs := ValidateAccount(urlInfo, map[string]string{"success_pattern": "("}, map[string]*string{"url": &u}, nil); errs["config.success_pattern"] == "" {
		t.Errorf("bad regex accepted: %v", errs)
	}
	for host, want := range map[string]bool{"home.example.com": true, "example": false, "-a.example.com": false, "a..b.com": false} {
		if ValidHostname(host) != want {
			t.Errorf("ValidHostname(%q)", host)
		}
	}
}

func TestRegistryComplete(t *testing.T) {
	want := []string{"spdyn", "cloudflare", "ipv64", "duckdns", "desec", "hetzner", "ionos", "strato", "dynu", "noip", "allinkl", "dyndns2", "url"}
	ps := Registry(nil)
	if len(ps) != len(want) {
		t.Fatalf("%d providers", len(ps))
	}
	for i, p := range ps {
		info := p.Info()
		if info.ID != want[i] || info.Name == "" || len(info.IPVersions) == 0 || len(info.SecretKeys()) == 0 {
			t.Errorf("provider %d: %+v", i, info)
		}
	}
}

// Without an IPv4 DuckDNS would publish the request's source address: no request is sent.
func TestDuckDNSWithoutIPv4(t *testing.T) {
	m := newMock(t, false, text("OK"))
	res := newDuckDNS(Bases{"duckdns": m.srv.URL}).Update(ctx, m.client(), Request{Hostname: "home.duckdns.org",
		IPv6: "2001:db8::10", Secrets: map[string]string{"token": "tok-123456"}})
	if res.Class != ClassTransient || res.Code != "no_ipv4" || len(m.requests()) != 0 {
		t.Fatalf("%+v, %d requests", res, len(m.requests()))
	}
	if !newDuckDNS(Bases{}).Info().NeedsIPv4 {
		t.Error("DuckDNS does not say it needs an IPv4")
	}
}

// A web page in front of the service (maintenance, firewall) is not a rejection of the
// credentials: it is tried again later. A real rejection still blocks.
func TestWebPageIsNoBadAuth(t *testing.T) {
	page := "<!DOCTYPE html>\n<html><head><title>Wartung</title></head><body>Bald wieder da.</body></html>"
	for _, tc := range []struct {
		name   string
		status int
		body   string
		auth   bool
		class  Class
	}{
		{"maintenance page 403", 403, page, false, ClassTransient},
		{"maintenance page 401", 401, "<html><body>maintenance</body></html>", false, ClassTransient},
		{"basic auth page", 401, page, true, ClassAuth},
		{"empty 401", 401, "", false, ClassAuth},
		{"badauth", 401, "badauth", false, ClassAuth},
		{"text 403", 403, "forbidden", false, ClassAuth},
	} {
		m := newMock(t, false, func(w http.ResponseWriter, _ recorded) {
			if tc.auth {
				w.Header().Set("WWW-Authenticate", `Basic realm="dyndns"`)
			}
			w.WriteHeader(tc.status)
			fmt.Fprint(w, tc.body)
		})
		p := Registry(Bases{"dyndns2": m.srv.URL})
		var dd Provider
		for _, x := range p {
			if x.Info().ID == "dyndns2" {
				dd = x
			}
		}
		res := dd.Update(ctx, m.client(), Request{Hostname: "home.example.com", IPv4: "203.0.113.10",
			Config: map[string]string{"server": m.srv.URL + "/nic/update", "username": "u"}, Secrets: map[string]string{"password": "p"}})
		if res.Class != tc.class {
			t.Errorf("%s: %+v", tc.name, res)
		}
		if tc.class == ClassTransient && res.RetryAfter < 30*time.Minute {
			t.Errorf("%s: retry after %v", tc.name, res.RetryAfter)
		}
	}
}
