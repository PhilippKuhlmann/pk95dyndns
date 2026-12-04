// Package fritzbox reads the external IPv4 address and the IPv6 prefix from an AVM FRITZ!Box,
// either through UPnP IGD (no login; needs „Statusinformationen über UPnP übertragen“) or
// TR-064 (login with digest authentication). Plain SOAP, no external library.
package fritzbox

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Client talks to one FRITZ!Box.
type Client struct {
	BaseURL  string // e.g. http://fritz.box:49000
	Mode     string // igd | tr064
	Username string
	Password string
	HTTP     *http.Client
}

// ErrUnauthorized: the TR-064 login was refused.
var ErrUnauthorized = errors.New("FRITZ!Box login refused")

// New returns a client with a 5 s timeout.
func New(baseURL, mode, user, password string) *Client {
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), Mode: mode, Username: user, Password: password,
		HTTP: &http.Client{Timeout: 5 * time.Second}}
}

type action struct {
	path    string
	service string
	name    string
}

var (
	igdIPv4   = action{"/igdupnp/control/WANIPConn1", "urn:schemas-upnp-org:service:WANIPConnection:1", "GetExternalIPAddress"}
	igdPrefix = action{"/igdupnp/control/WANIPConn1", "urn:schemas-upnp-org:service:WANIPConnection:1", "X_AVM_DE_GetIPv6Prefix"}
	tr064PPP  = action{"/upnp/control/wanpppconn1", "urn:dslforum-org:service:WANPPPConnection:1", "GetExternalIPAddress"}
	tr064IP   = action{"/upnp/control/wanipconnection1", "urn:dslforum-org:service:WANIPConnection:1", "GetExternalIPAddress"}
)

// ExternalIPv4 returns the WAN IPv4 address.
func (c *Client) ExternalIPv4(ctx context.Context) (netip.Addr, error) {
	actions := []action{igdIPv4}
	if c.Mode == "tr064" {
		actions = []action{tr064PPP, tr064IP} // DSL (PPP) first, then cable/fibre (IP)
	}
	var lastErr error
	for _, a := range actions {
		body, err := c.call(ctx, a)
		if err != nil {
			lastErr = err
			if errors.Is(err, ErrUnauthorized) {
				return netip.Addr{}, err
			}
			continue
		}
		v := tag(body, "NewExternalIPAddress")
		ip, err := netip.ParseAddr(v)
		if err != nil || !ip.Is4() {
			lastErr = fmt.Errorf("FRITZ!Box answered without an IPv4 address")
			continue
		}
		return ip, nil
	}
	return netip.Addr{}, lastErr
}

// IPv6Prefix returns the prefix the FRITZ!Box got delegated (e.g. a /56). It always uses
// IGD: TR-064 has no documented action for it.
func (c *Client) IPv6Prefix(ctx context.Context) (netip.Prefix, error) {
	body, err := c.call(ctx, igdPrefix)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr, err := netip.ParseAddr(tag(body, "NewIPv6Prefix"))
	if err != nil || !addr.Is6() {
		return netip.Prefix{}, fmt.Errorf("FRITZ!Box answered without an IPv6 prefix")
	}
	bits, err := strconv.Atoi(tag(body, "NewPrefixLength"))
	if err != nil || bits < 1 || bits > 64 {
		return netip.Prefix{}, fmt.Errorf("FRITZ!Box answered with an invalid prefix length")
	}
	return netip.PrefixFrom(addr, bits).Masked(), nil
}

var tagRE = map[string]*regexp.Regexp{}

func tag(body, name string) string {
	re, ok := tagRE[name]
	if !ok {
		re = regexp.MustCompile(`<(?:\w+:)?` + name + `>\s*([^<]*?)\s*</(?:\w+:)?` + name + `>`)
		tagRE[name] = re
	}
	m := re.FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	return m[1]
}

func init() {
	for _, n := range []string{"NewExternalIPAddress", "NewIPv6Prefix", "NewPrefixLength"} {
		tag("", n) // build the regexps before concurrent use
	}
}

func envelope(a action) string {
	return `<?xml version="1.0" encoding="utf-8"?>` +
		`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">` +
		`<s:Body><u:` + a.name + ` xmlns:u="` + a.service + `"/></s:Body></s:Envelope>`
}

func (c *Client) call(ctx context.Context, a action) (string, error) {
	body, status, challenge, err := c.post(ctx, a, "")
	if err != nil {
		return "", err
	}
	if status == http.StatusUnauthorized && challenge != "" && c.Username != "" {
		auth, err := digest(challenge, c.Username, c.Password, http.MethodPost, a.path)
		if err != nil {
			return "", err
		}
		body, status, _, err = c.post(ctx, a, auth)
		if err != nil {
			return "", err
		}
	}
	switch {
	case status == http.StatusUnauthorized:
		return "", ErrUnauthorized
	case status != http.StatusOK:
		return "", fmt.Errorf("FRITZ!Box answered HTTP %d", status)
	}
	return body, nil
}

func (c *Client) post(ctx context.Context, a action, auth string) (string, int, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+a.path, strings.NewReader(envelope(a)))
	if err != nil {
		return "", 0, "", err
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SoapAction", a.service+"#"+a.name)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", 0, "", fmt.Errorf("FRITZ!Box not reachable: %w", unwrapURL(err))
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", 0, "", err
	}
	return string(b), resp.StatusCode, resp.Header.Get("WWW-Authenticate"), nil
}

func unwrapURL(err error) error {
	var ue interface{ Unwrap() error }
	if errors.As(err, &ue) {
		if inner := ue.Unwrap(); inner != nil {
			return inner
		}
	}
	return err
}

var digestParamRE = regexp.MustCompile(`(\w+)=(?:"([^"]*)"|([^,\s]*))`)

// digest builds an RFC 2617 Digest Authorization header (MD5, qop=auth), as TR-064 uses.
func digest(challenge, user, password, method, uri string) (string, error) {
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(challenge)), "digest ") {
		return "", fmt.Errorf("FRITZ!Box asks for an unsupported login method")
	}
	p := map[string]string{}
	for _, m := range digestParamRE.FindAllStringSubmatch(challenge, -1) {
		v := m[2]
		if v == "" {
			v = m[3]
		}
		p[strings.ToLower(m[1])] = v
	}
	if p["nonce"] == "" || p["realm"] == "" {
		return "", fmt.Errorf("FRITZ!Box sent an invalid login challenge")
	}
	h := func(s string) string {
		sum := md5.Sum([]byte(s))
		return hex.EncodeToString(sum[:])
	}
	cb := make([]byte, 8)
	if _, err := rand.Read(cb); err != nil {
		return "", err
	}
	cnonce := hex.EncodeToString(cb)
	ha1 := h(user + ":" + p["realm"] + ":" + password)
	ha2 := h(method + ":" + uri)
	nc := "00000001"
	var resp string
	qop := ""
	if strings.Contains(p["qop"], "auth") {
		qop = "auth"
		resp = h(ha1 + ":" + p["nonce"] + ":" + nc + ":" + cnonce + ":" + qop + ":" + ha2)
	} else {
		resp = h(ha1 + ":" + p["nonce"] + ":" + ha2)
	}
	out := fmt.Sprintf(`Digest username="%s", realm="%s", nonce="%s", uri="%s", response="%s"`,
		user, p["realm"], p["nonce"], uri, resp)
	if qop != "" {
		out += fmt.Sprintf(`, qop=%s, nc=%s, cnonce="%s"`, qop, nc, cnonce)
	}
	if p["opaque"] != "" {
		out += fmt.Sprintf(`, opaque="%s"`, p["opaque"])
	}
	return out, nil
}
