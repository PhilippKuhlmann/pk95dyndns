// Package provider implements the DNS providers. Every provider maps its answers to a result
// class (docs/design.md §5) so the engine can decide between done, retry and stop.
package provider

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"pk95dyndns/internal/netx"
)

// Class is the outcome of an update.
type Class string

// Result classes.
const (
	ClassOK        Class = "ok"
	ClassTransient Class = "transient"
	ClassAuth      Class = "auth"
	ClassEntry     Class = "entry"
	ClassAbuse     Class = "abuse"
)

// Field describes one input of an account or entry form.
type Field struct {
	Key         string   `json:"key"`
	Label       string   `json:"label"`
	Type        string   `json:"type"` // string, int, bool, select, url, text, regex
	Secret      bool     `json:"secret,omitempty"`
	Required    bool     `json:"required"`
	Default     any      `json:"default,omitempty"`
	Min         *int     `json:"min,omitempty"`
	Max         *int     `json:"max,omitempty"`
	Options     []Option `json:"options,omitempty"`
	Help        string   `json:"help,omitempty"`
	Placeholder string   `json:"placeholder,omitempty"`
}

// Option is one choice of a select field.
type Option struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

// Info is the catalog entry of a provider (GET /api/providers).
type Info struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Families      []string `json:"families"`
	IPVersions    []string `json:"ip_versions"`
	Combined      bool     `json:"combined"`
	CanCreate     bool     `json:"can_create"`
	CanTest       bool     `json:"can_test"`
	MaxEntries    int      `json:"max_entries"`     // per account, 0 = unlimited
	HostSuffix    string   `json:"hostname_suffix"` // required ending of the hostname
	Help          string   `json:"help"`
	DocsURL       string   `json:"docs_url"`
	AccountFields []Field  `json:"account_fields"`
	EntryFields   []Field  `json:"entry_fields"`

	// NeedsIPv4: a request without IPv4 makes the provider take the request's source address,
	// which behind CGNAT or DS-Lite belongs to the network operator.
	NeedsIPv4 bool `json:"-"`
}

// SecretKeys returns the keys of the secret account fields.
func (i Info) SecretKeys() []string {
	var out []string
	for _, f := range i.AccountFields {
		if f.Secret {
			out = append(out, f.Key)
		}
	}
	return out
}

// Request is one update of one hostname.
type Request struct {
	Hostname string
	IPv4     string // "" = do not set
	IPv6     string // "" = do not set
	Config   map[string]string
	Secrets  map[string]string
	Options  map[string]any
	State    map[string]string // provider-owned state of the entry (stored encrypted)
}

// Result is the outcome of Update.
type Result struct {
	Class      Class
	Code       string        // normalised code: good, nochg, badauth, nohost, http_429, timeout …
	Message    string        // German, may contain provider text (the engine redacts it)
	RetryAfter time.Duration // minimum wait before the next attempt (0 = backoff decides)
	State      map[string]string
}

// TestResult is the outcome of a credential check. OK is nil when the provider cannot check
// credentials without changing a record.
type TestResult struct {
	OK      *bool  `json:"ok"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message"`
}

// Provider is one DNS provider.
type Provider interface {
	Info() Info
	Update(ctx context.Context, c *Client, r Request) Result
	Test(ctx context.Context, c *Client, r Request) TestResult
}

// Bases overrides provider base URLs (tests). Keys are provider ids.
type Bases map[string]string

func (b Bases) get(id, def string) string {
	if v, ok := b[id]; ok && v != "" {
		return strings.TrimRight(v, "/")
	}
	return def
}

// Registry returns all providers in display order.
func Registry(b Bases) []Provider {
	return []Provider{
		newSpdyn(b), newCloudflare(b), newIPv64(b), newDuckDNS(b), newDesec(b), newHetzner(b),
		newIONOS(b), newStrato(b), newDynu(b), newNoIP(b), newAllInkl(b), newGenericDynDNS2(), newGenericURL(),
	}
}

// ByID returns the providers keyed by id.
func ByID(ps []Provider) map[string]Provider {
	m := make(map[string]Provider, len(ps))
	for _, p := range ps {
		m[p.Info().ID] = p
	}
	return m
}

// Client sends provider requests with a fixed User-Agent and size limits.
type Client struct {
	HTTP      *http.Client
	UserAgent string
}

// NewClient returns a client with a 20 s timeout. Redirects are followed only to https
// (or within the LAN), at most 3 times.
func NewClient(userAgent string) *Client {
	return &Client{
		UserAgent: userAgent,
		HTTP: &http.Client{
			Timeout: 20 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 3 {
					return errors.New("too many redirects")
				}
				if req.URL.Scheme != "https" && !netx.IsPrivateHost(req.URL.Hostname()) {
					return errors.New("redirect to plain http refused")
				}
				return nil
			},
		},
	}
}

// response is a read HTTP answer.
type response struct {
	Status       int
	Body         string
	RetryAfter   time.Duration
	Authenticate bool // WWW-Authenticate: the server asks for credentials
}

const maxBody = 64 << 10

// do sends req and reads at most 64 KiB of the answer.
func (c *Client) do(req *http.Request) (*response, error) {
	req.Header.Set("User-Agent", c.UserAgent)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, err
	}
	return &response{Status: resp.StatusCode, Body: string(body), RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After")),
		Authenticate: resp.Header.Get("WWW-Authenticate") != ""}, nil
}

func parseRetryAfter(v string) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if s, err := strconv.Atoi(v); err == nil && s > 0 {
		return time.Duration(s) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

// netError turns a transport error into a transient result without the URL (it may carry a token).
func netError(err error) Result {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	var ne net.Error
	if (errors.As(err, &ne) && ne.Timeout()) || errors.Is(err, context.DeadlineExceeded) {
		return Result{Class: ClassTransient, Code: "timeout", Message: "Der Anbieter antwortet nicht (Zeitüberschreitung)."}
	}
	return Result{Class: ClassTransient, Code: "network", Message: "Der Anbieter ist nicht erreichbar: " + err.Error()}
}

// httpStatusResult classifies an answer by its status code alone.
func httpStatusResult(resp *response) Result {
	code := fmt.Sprintf("http_%d", resp.Status)
	switch {
	case (resp.Status == http.StatusUnauthorized || resp.Status == http.StatusForbidden) && webPage(resp):
		// A maintenance or firewall page in front of the service, not its answer: try again later
		// instead of treating the credentials as wrong.
		return Result{Class: ClassTransient, Code: code, RetryAfter: max(resp.RetryAfter, 30*time.Minute),
			Message: fmt.Sprintf("Der Anbieter zeigt eine Webseite statt einer Antwort (HTTP %d), etwa wegen Wartung.", resp.Status)}
	case resp.Status == http.StatusUnauthorized || resp.Status == http.StatusForbidden:
		return Result{Class: ClassAuth, Code: "badauth", Message: Message("badauth")}
	case resp.Status == http.StatusTooManyRequests:
		return Result{Class: ClassTransient, Code: code, RetryAfter: resp.RetryAfter,
			Message: "Der Anbieter begrenzt die Anfragen (HTTP 429)."}
	case resp.Status >= 500:
		return Result{Class: ClassTransient, Code: code, RetryAfter: resp.RetryAfter,
			Message: fmt.Sprintf("Störung beim Anbieter (HTTP %d).", resp.Status)}
	case resp.Status == http.StatusNotFound:
		return Result{Class: ClassEntry, Code: "nohost", Message: Message("nohost")}
	case resp.Status >= 400:
		return Result{Class: ClassEntry, Code: "config",
			Message: fmt.Sprintf("Der Anbieter lehnt die Anfrage ab (HTTP %d): %s", resp.Status, Snippet(resp.Body))}
	}
	return Result{Class: ClassOK, Code: "good", Message: Message("good")}
}

// webPage reports an HTML page that does not ask for credentials (no WWW-Authenticate).
func webPage(resp *response) bool {
	if resp.Authenticate {
		return false
	}
	b := strings.ToLower(strings.TrimSpace(resp.Body))
	return strings.HasPrefix(b, "<!doctype html") || strings.HasPrefix(b, "<html")
}

// Snippet returns the first 200 characters of a provider answer on one line.
func Snippet(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 200 {
		return string(r[:200]) + "…"
	}
	return s
}

var messages = map[string]string{
	"good":       "Aktualisiert.",
	"nochg":      "Unverändert (der Anbieter hatte die Adresse schon).",
	"badauth":    "Der Anbieter hat die Zugangsdaten abgelehnt.",
	"nohost":     "Der Anbieter kennt den Namen nicht.",
	"notfqdn":    "Der Name ist kein vollständiger Hostname.",
	"numhost":    "Zu viele Hostnamen in einer Anfrage.",
	"notyours":   "Der Name gehört zu einem anderen Konto.",
	"abuse":      "Der Anbieter hat den Namen wegen Missbrauchs gesperrt.",
	"badagent":   "Der Anbieter lehnt dieses Programm ab (badagent).",
	"notdonator": "Die Funktion ist nur mit einem bezahlten Konto verfügbar.",
	"dnserr":     "DNS-Fehler beim Anbieter.",
	"911":        "Störung beim Anbieter (911).",
	"unknown":    "Unerwartete Antwort des Anbieters.",
}

// Message returns the German text for a normalised code.
func Message(code string) string {
	if m, ok := messages[code]; ok {
		return m
	}
	return "Fehler: " + code
}

// Option helpers for entry options (JSON numbers arrive as float64).

func optString(o map[string]any, k, def string) string {
	if v, ok := o[k].(string); ok && v != "" {
		return v
	}
	return def
}

func optInt(o map[string]any, k string, def int) int {
	switch v := o[k].(type) {
	case float64:
		return int(v)
	case int:
		return v
	}
	return def
}

func optBool(o map[string]any, k string) bool {
	v, _ := o[k].(bool)
	return v
}

func intp(i int) *int { return &i }

func boolp(b bool) *bool { return &b }

var (
	allVersions = []string{"ipv4", "ipv6", "both"}
	bothFams    = []string{"ipv4", "ipv6"}
)

// ValidateAccount checks config and secret values against the provider's account fields.
// secrets: a nil value clears the secret; a missing key keeps the stored one (haveSecret).
// Errors are keyed "config.<key>" / "secrets.<key>".
func ValidateAccount(info Info, config map[string]string, secrets map[string]*string, haveSecret map[string]bool) map[string]string {
	errs := map[string]string{}
	known := map[string]Field{}
	for _, f := range info.AccountFields {
		known[f.Key] = f
	}
	for k := range config {
		if f, ok := known[k]; !ok || f.Secret {
			errs["config."+k] = "Unbekanntes Feld."
		}
	}
	for k := range secrets {
		if f, ok := known[k]; !ok || !f.Secret {
			errs["secrets."+k] = "Unbekanntes Feld."
		}
	}
	for _, f := range info.AccountFields {
		if f.Secret {
			key := "secrets." + f.Key
			v, given := secrets[f.Key]
			switch {
			case given && v == nil && f.Required:
				errs[key] = "Pflichtfeld."
			case given && v != nil:
				if strings.TrimSpace(*v) == "" && f.Required {
					errs[key] = "Pflichtfeld."
				} else if msg := checkValue(f, *v); msg != "" {
					errs[key] = msg
				}
			case !given && f.Required && !haveSecret[f.Key]:
				errs[key] = "Pflichtfeld."
			}
			continue
		}
		key := "config." + f.Key
		v := config[f.Key]
		if strings.TrimSpace(v) == "" {
			if f.Required {
				errs[key] = "Pflichtfeld."
			}
			continue
		}
		if msg := checkValue(f, v); msg != "" {
			errs[key] = msg
		}
	}
	return errs
}

func checkValue(f Field, v string) string {
	if len(v) > 4096 {
		return "Zu lang (höchstens 4096 Zeichen)."
	}
	if strings.ContainsAny(v, "\r\n") && f.Type != "text" {
		return "Zeilenumbrüche sind nicht erlaubt."
	}
	switch f.Type {
	case "url":
		return checkURL(v)
	case "regex":
		if _, err := regexp.Compile(v); err != nil {
			return "Ungültiger regulärer Ausdruck."
		}
	case "select":
		for _, o := range f.Options {
			if o.Value == v {
				return ""
			}
		}
		return "Ungültige Auswahl."
	}
	return ""
}

var placeholders = strings.NewReplacer("{hostname}", "x", "{ipv4}", "x", "{ipv6}", "x",
	"{username}", "x", "{password}", "x")

// checkURL allows https everywhere and http only into the LAN.
func checkURL(raw string) string {
	u, err := url.Parse(placeholders.Replace(raw))
	if err != nil || u.Host == "" {
		return "Ungültige Adresse."
	}
	switch u.Scheme {
	case "https":
		return ""
	case "http":
		if netx.IsPrivateHost(u.Hostname()) {
			return ""
		}
		return "Unverschlüsseltes http:// ist nur zu einer Adresse im LAN erlaubt."
	}
	return "Die Adresse muss mit https:// beginnen."
}

// ValidateOptions checks entry options against the provider's entry fields and returns them
// normalised (defaults filled in). Errors are keyed "options.<key>".
func ValidateOptions(info Info, in map[string]any) (map[string]any, map[string]string) {
	errs := map[string]string{}
	out := map[string]any{}
	known := map[string]bool{}
	for _, f := range info.EntryFields {
		known[f.Key] = true
	}
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !known[k] {
			errs["options."+k] = "Unbekanntes Feld."
		}
	}
	for _, f := range info.EntryFields {
		key := "options." + f.Key
		v, given := in[f.Key]
		if !given || v == nil {
			if f.Required {
				errs[key] = "Pflichtfeld."
			}
			if f.Default != nil {
				out[f.Key] = f.Default
			}
			continue
		}
		switch f.Type {
		case "bool":
			b, ok := v.(bool)
			if !ok {
				errs[key] = "Ja oder Nein erwartet."
				continue
			}
			out[f.Key] = b
		case "int":
			n, ok := v.(float64)
			if !ok || n != float64(int(n)) {
				errs[key] = "Ganze Zahl erwartet."
				continue
			}
			if (f.Min != nil && int(n) < *f.Min) || (f.Max != nil && int(n) > *f.Max) {
				errs[key] = fmt.Sprintf("Erlaubt: %d bis %d.", *f.Min, *f.Max)
				continue
			}
			out[f.Key] = int(n)
		default:
			s, ok := v.(string)
			if !ok {
				errs[key] = "Text erwartet."
				continue
			}
			s = strings.TrimSpace(s)
			if s == "" {
				if f.Required {
					errs[key] = "Pflichtfeld."
				}
				if f.Default != nil {
					out[f.Key] = f.Default
				} else {
					out[f.Key] = ""
				}
				continue
			}
			if msg := checkValue(f, s); msg != "" {
				errs[key] = msg
				continue
			}
			if f.Key == "zone" {
				s = strings.TrimSuffix(strings.ToLower(s), ".")
				if !ValidHostname(s) {
					errs[key] = "Ungültiger Zonenname."
					continue
				}
			}
			out[f.Key] = s
		}
	}
	return out, errs
}

var hostnameRE = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidHostname reports whether s is a lowercase FQDN with at least two labels.
func ValidHostname(s string) bool {
	return len(s) <= 253 && hostnameRE.MatchString(s)
}

// relativeName returns host relative to zone ("@" for the apex), or false if host is not in zone.
func relativeName(host, zone string) (string, bool) {
	if host == zone {
		return "@", true
	}
	if strings.HasSuffix(host, "."+zone) {
		return strings.TrimSuffix(host, "."+zone), true
	}
	return "", false
}

// zoneCandidates returns the parent names of host, longest first, without the TLD:
// a.b.example.com → a.b.example.com, b.example.com, example.com.
func zoneCandidates(host string) []string {
	labels := strings.Split(host, ".")
	var out []string
	for i := 0; i < len(labels)-1; i++ {
		out = append(out, strings.Join(labels[i:], "."))
	}
	return out
}
