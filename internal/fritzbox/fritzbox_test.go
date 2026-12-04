package fritzbox

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func md5hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

func soap(action, inner string) string {
	return `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>` +
		`<u:` + action + `Response xmlns:u="urn:x">` + inner + `</u:` + action + `Response></s:Body></s:Envelope>`
}

func TestIGD(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/igdupnp/control/WANIPConn1" {
			w.WriteHeader(404)
			return
		}
		switch {
		case strings.HasSuffix(r.Header.Get("SoapAction"), "#GetExternalIPAddress") && strings.Contains(string(b), "GetExternalIPAddress"):
			fmt.Fprint(w, soap("GetExternalIPAddress", "<NewExternalIPAddress>203.0.113.10</NewExternalIPAddress>"))
		case strings.HasSuffix(r.Header.Get("SoapAction"), "#X_AVM_DE_GetIPv6Prefix"):
			fmt.Fprint(w, soap("X_AVM_DE_GetIPv6Prefix",
				"<NewIPv6Prefix>2001:db8:1234:5600::</NewIPv6Prefix><NewPrefixLength>56</NewPrefixLength>"))
		default:
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()
	c := New(srv.URL+"/", "igd", "", "")
	ip, err := c.ExternalIPv4(context.Background())
	if err != nil || ip.String() != "203.0.113.10" {
		t.Fatalf("ExternalIPv4 = %v %v", ip, err)
	}
	p, err := c.IPv6Prefix(context.Background())
	if err != nil || p.String() != "2001:db8:1234:5600::/56" {
		t.Fatalf("IPv6Prefix = %v %v", p, err)
	}
}

var authRE = regexp.MustCompile(`(\w+)="?([^",]*)"?`)

// TestTR064Digest runs the RFC 2617 exchange against a server that checks the response hash,
// and falls back from the PPP to the IP connection service.
func TestTR064Digest(t *testing.T) {
	const realm, nonce, user, pw = "F!Box SOAP-Auth", "N0NCE", "admin", "pw-123456"
	paths := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		auth := r.Header.Get("Authorization")
		if auth == "" {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Digest realm="%s", nonce="%s", algorithm=MD5, qop="auth"`, realm, nonce))
			w.WriteHeader(401)
			return
		}
		p := map[string]string{}
		for _, m := range authRE.FindAllStringSubmatch(strings.TrimPrefix(auth, "Digest "), -1) {
			p[m[1]] = m[2]
		}
		ha1 := md5hex(p["username"] + ":" + realm + ":" + pw)
		ha2 := md5hex("POST:" + r.URL.Path)
		want := md5hex(ha1 + ":" + nonce + ":" + p["nc"] + ":" + p["cnonce"] + ":" + p["qop"] + ":" + ha2)
		if p["response"] != want || p["uri"] != r.URL.Path {
			w.WriteHeader(401)
			return
		}
		if r.URL.Path == "/upnp/control/wanpppconn1" {
			w.WriteHeader(500) // no PPP connection (cable)
			return
		}
		fmt.Fprint(w, soap("GetExternalIPAddress", "<NewExternalIPAddress>203.0.113.20</NewExternalIPAddress>"))
	}))
	defer srv.Close()

	ip, err := New(srv.URL, "tr064", user, pw).ExternalIPv4(context.Background())
	if err != nil || ip.String() != "203.0.113.20" {
		t.Fatalf("ExternalIPv4 = %v %v (paths %v)", ip, err, paths)
	}
	if _, err := New(srv.URL, "tr064", user, "wrong").ExternalIPv4(context.Background()); err != ErrUnauthorized {
		t.Fatalf("wrong password: %v", err)
	}
}

func TestUnreachable(t *testing.T) {
	c := New("http://127.0.0.1:1", "igd", "", "")
	if _, err := c.ExternalIPv4(context.Background()); err == nil {
		t.Fatal("no error")
	}
}
