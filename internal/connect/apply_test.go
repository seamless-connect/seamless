package connect_test

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
)

const applyPath = "/sync/v2/domainTemplates/providers/service.example/services/web/apply"

func TestApply(t *testing.T) {
	// The query keeps its order, its escapes and the characters of the
	// signature exactly; the provider verifies the signature over them.
	const query = "domain=example.com&host=www&IP=192.0.2.1&RANDOMTEXT=shm%3A1551036164%3Ahello" +
		"&redirect_uri=https%3A%2F%2Fservice.example%2Fdone&state=a+b&sig=Ab+c/d%2Be==&key=_dck1"

	f := newFixture(t)
	resp := f.get(t, applyPath+"?"+query)

	want := "https://connect.example.net/sync/v2/domainTemplates/providers/service.example/services/web/apply?" + query
	if resp.Code != http.StatusFound || resp.Header().Get("Location") != want {
		t.Fatalf("status %d, Location %q\nwant 302 and %q", resp.Code, resp.Header().Get("Location"), want)
	}

	if resp.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control %q", resp.Header().Get("Cache-Control"))
	}

	if !contains(f.provider.asked, nativeTemplate) {
		t.Errorf("the template was not checked: asked %q", f.provider.asked)
	}

	log := f.log.String()
	for _, secret := range []string{"example.com", "192.0.2.1", "sig", "service.example%2Fdone"} {
		if strings.Contains(log, secret) {
			t.Errorf("the log holds %q:\n%s", secret, log)
		}
	}

	for _, field := range []string{`"outcome":"handed off"`, `"dnsProvider":"dns.example.net"`, `"providerId":"service.example"`} {
		if !strings.Contains(log, field) {
			t.Errorf("the log lacks %s:\n%s", field, log)
		}
	}
}

// TestApplyQueryAsReceived checks that only the domain parameter is read:
// the rest goes to the provider as received, even what Go's query parser
// rejects.
func TestApplyQueryAsReceived(t *testing.T) {
	for _, query := range []string{
		"domain=example.com&TEXT=a;b",
		"domain=example.com&x=%zz",
		"%zz=1&domain=example.com",
		"domain=example%2Ecom&host=",
		"domain=Example.COM",
		"x&domain=example.com&&",
	} {
		resp := newFixture(t).get(t, applyPath+"?"+query)

		want := "https://connect.example.net/sync/v2/domainTemplates/providers/service.example/services/web/apply?" + query
		if resp.Code != http.StatusFound || resp.Header().Get("Location") != want {
			t.Errorf("%s: status %d, Location %q", query, resp.Code, resp.Header().Get("Location"))
		}
	}
}

func TestApplyTemplateCheckFails(t *testing.T) {
	// When the provider cannot say whether it supports the template, the
	// user is sent on and the provider answers it.
	for _, r := range []*reply{{500, ""}, nil} {
		f := newFixture(t)

		delete(f.provider.replies, nativeTemplate)
		if r != nil {
			f.provider.replies[nativeTemplate] = *r
		}

		if resp := f.get(t, applyPath+"?domain=example.com"); resp.Code != http.StatusFound {
			t.Errorf("status %d, want 302", resp.Code)
		}
	}
}

func TestApplyPages(t *testing.T) {
	tests := []struct {
		name     string
		target   string
		settings *reply
		template *reply
		want     int
		says     string
		// facts are the page's facts, as label=value, joined by "; ".
		facts string
	}{
		{
			name: "no query", target: applyPath, want: http.StatusBadRequest, says: "does not name one domain",
		},
		{
			name: "no domain", target: applyPath + "?host=www", want: http.StatusBadRequest, says: "does not name one domain",
		},
		{
			name: "two domains", target: applyPath + "?domain=example.com&domain=example.net",
			want: http.StatusBadRequest, says: "does not name one domain",
		},
		{
			name: "bad escape in the domain", target: applyPath + "?domain=example%zz.com",
			want: http.StatusBadRequest, says: "does not name one domain",
		},
		{
			name: "escaped domain name twice", target: applyPath + "?domain=example.com&%64omain=example.net",
			want: http.StatusBadRequest, says: "does not name one domain",
		},
		{
			name: "invalid id", target: "/sync/v2/domainTemplates/providers/service.example/services/w%20b/apply?domain=example.com",
			want: http.StatusBadRequest, says: "not a valid Domain Connect link",
		},
		{
			name: "no provider", target: applyPath + "?domain=example.net", want: http.StatusNotFound,
			says: "could not find a DNS provider", facts: "domain=<code>example.net</code>",
		},
		{
			name: "invalid domain", target: applyPath + "?domain=com", want: http.StatusBadRequest,
			says: "could not find a DNS provider", facts: "domain=<code>com</code>",
		},
		{
			name: "provider failure", target: applyPath + "?domain=example.com", settings: &reply{500, ""},
			want: http.StatusBadGateway, says: "could not find a DNS provider", facts: "domain=<code>example.com</code>",
		},
		{
			name: "no synchronous flow", target: applyPath + "?domain=example.com",
			settings: &reply{200, `{"providerId": "dns.example.net", "providerName": "Example DNS", "urlAPI": "https://api.example.net/dc"}`},
			want:     http.StatusNotFound, says: "Example DNS does not offer Domain Connect links",
			facts: "domain=<code>example.com</code>; DNS provider=Example DNS",
		},
		{
			name: "template not supported", target: applyPath + "?domain=example.com", template: &reply{404, ""},
			want: http.StatusNotFound, says: "Example DNS Brand does not support this service",
			facts: "domain=<code>example.com</code>; DNS provider=Example DNS Brand",
		},
		{
			name: "name is escaped", target: applyPath + "?domain=example.com", template: &reply{404, ""},
			settings: &reply{200, `{"providerId": "dns.example.net", "providerName": "<b>DNS</b>",
				"urlSyncUX": "https://connect.example.net/sync", "urlAPI": "https://api.example.net/dc"}`},
			want: http.StatusNotFound, says: "&lt;b&gt;DNS&lt;/b&gt; does not support",
			facts: "domain=<code>example.com</code>; DNS provider=&lt;b&gt;DNS&lt;/b&gt;",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			if tt.settings != nil {
				f.provider.replies[nativeSettings] = *tt.settings
			}

			if tt.template != nil {
				f.provider.replies[nativeTemplate] = *tt.template
			}

			resp := f.get(t, tt.target)
			if resp.Code != tt.want || resp.Header().Get("Location") != "" {
				t.Errorf("status %d, Location %q; want %d and none", resp.Code, resp.Header().Get("Location"), tt.want)
			}

			if b := resp.Body.String(); !strings.Contains(b, tt.says) {
				t.Errorf("page does not say %q:\n%s", tt.says, b)
			}

			if ct := resp.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
				t.Errorf("Content-Type %q", ct)
			}

			if got := pageFacts(resp.Body.String()); got != tt.facts {
				t.Errorf("facts %q; want %q", got, tt.facts)
			}
		})
	}
}

var factRE = regexp.MustCompile(`<dt>(.*?)</dt><dd>(.*?)</dd>`)

// pageFacts returns the facts of a page, as label=value, joined by "; ".
func pageFacts(page string) string {
	var facts []string
	for _, m := range factRE.FindAllStringSubmatch(page, -1) {
		facts = append(facts, m[1]+"="+m[2])
	}

	return strings.Join(facts, "; ")
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}

	return false
}
