package connect_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.seamlessconnect.org/seamless/dc/discovery"
	"go.seamlessconnect.org/seamless/dc/dnszone"
	"go.seamlessconnect.org/seamless/dc/signature"
	dctemplate "go.seamlessconnect.org/seamless/dc/template"
	"go.seamlessconnect.org/seamless/internal/connect"
	"go.seamlessconnect.org/seamless/internal/seal"
	dcprovider "go.seamlessconnect.org/seamless/provider"
	"go.seamlessconnect.org/seamless/registry"
)

// The domains of the driver tests. example.org has no _domainconnect
// record, and its name servers are at the fake DNS provider.
const (
	ownDomain  = "example.org"
	testDomain = "sc-fake-zone.example"
	ownApply   = "/sync/v2/domainTemplates/providers/service.example/services/web/apply"
	ownSupport = "/v2/domainTemplates/providers/service.example/services/web"
)

// webTemplate is the template of the driver tests: an A record and a TXT
// record that replaces the one with its prefix.
const webTemplate = `{
	"providerId": "service.example", "providerName": "Example Service",
	"serviceId": "web", "serviceName": "Example Web",
	"records": [
		{"type": "A", "host": "@", "pointsTo": "%ip%", "ttl": 1800},
		{"type": "TXT", "host": "@", "data": "site=%id%", "ttl": 1800,
		 "txtConflictMatchingMode": "Prefix", "txtConflictMatchingPrefix": "site="}
	]
}`

// nameServers answers NS lookups from a map; a missing name does not
// exist.
type nameServers map[string][]string

func (m nameServers) LookupNS(_ context.Context, name string) ([]*net.NS, error) {
	hosts, ok := m[strings.TrimSuffix(name, ".")]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}

	out := make([]*net.NS, len(hosts))
	for i, h := range hosts {
		out[i] = &net.NS{Host: h + "."}
	}

	return out, nil
}

// templates answers from a map of templates by "providerId/serviceId",
// or with err when it is set.
type templates struct {
	byKey map[string]*dctemplate.Template
	err   error
}

func (ts *templates) Template(_ context.Context, providerID, serviceID string) (*dctemplate.Template, error) {
	if ts.err != nil {
		return nil, ts.err
	}

	t, ok := ts.byKey[providerID+"/"+serviceID]
	if !ok {
		return nil, registry.ErrNotFound
	}

	return t, nil
}

func (ts *templates) set(t *testing.T, serviceID, body string) {
	t.Helper()

	tmpl, err := dctemplate.Parse([]byte(body), dctemplate.Options{})
	if err != nil {
		t.Fatal(err)
	}

	ts.byKey["service.example/"+serviceID] = tmpl
}

// driver is a fake DNS provider. Its zone holds records, and it records
// what Zone was asked.
type driver struct {
	id       string
	base     string
	redirect string // RedirectURL; the right one when empty
	zone     []dnszone.Record
	err      error
	authErr  error    // the error of AuthorizeURL
	asked    []string // code, state and zone of each call to Zone
	// verifiers are the code verifiers of each call to AuthorizeURL and
	// Zone.
	verifiers []string
	// zones are the zones of each call to AuthorizeURL.
	zones []string
}

func (d *driver) Provider() dcprovider.Provider {
	return dcprovider.Provider{ID: d.id, Name: "Fake DNS", NameServers: []string{d.id + "-dns.example"}}
}

func (d *driver) RedirectURL() string {
	if d.redirect != "" {
		return d.redirect
	}

	return d.base + "/oauth/" + d.id + "/callback"
}

func (d *driver) AuthorizeURL(state, verifier, zone string) (string, error) {
	if d.authErr != nil {
		return "", d.authErr
	}

	d.verifiers = append(d.verifiers, verifier)
	d.zones = append(d.zones, zone)

	return "https://signin.example/authorize?state=" + url.QueryEscape(state), nil
}

func (d *driver) Zone(_ context.Context, code, state, verifier, zone string) ([]dnszone.Record, error) {
	d.asked = append(d.asked, code, state, zone)
	d.verifiers = append(d.verifiers, verifier)

	return d.zone, d.err
}

// ownFixture is a service with a fake driver.
type ownFixture struct {
	handler   http.Handler
	driver    *driver
	templates *templates
	// keys holds the public keys of signed requests.
	keys *resolver
	now  time.Time
	log  *bytes.Buffer
}

func ownConfig(t *testing.T, f *ownFixture, baseURL string) connect.Config {
	t.Helper()

	key := make([]byte, seal.KeySize)
	_, _ = rand.Read(key) // never fails

	box, err := seal.New(key)
	if err != nil {
		t.Fatal(err)
	}

	return connect.Config{
		BaseURL:     baseURL,
		Discovery:   &discovery.Client{Resolver: &resolver{records: map[string][]string{}}, HTTP: &provider{replies: map[string]reply{}}},
		Logger:      slog.New(slog.NewJSONHandler(f.log, nil)),
		Drivers:     []connect.Driver{f.driver, &driver{id: "other", base: baseURL}},
		NameServers: nameServers{ownDomain: {"ns1.fake-dns.example", "ns2.fake-dns.example"}},
		TestDomains: true,
		Templates:   f.templates,
		Sessions:    box,
		Resolver:    f.keys,
		Now:         func() time.Time { return f.now },
	}
}

func newOwnFixture(t *testing.T) *ownFixture {
	t.Helper()

	f := &ownFixture{
		driver: &driver{id: "fake", base: base, zone: []dnszone.Record{
			{Name: ownDomain + ".", Type: dnszone.TypeA, TTL: 3600, Data: "198.51.100.7"},
			{Name: ownDomain + ".", Type: dnszone.TypeTXT, TTL: 3600, Data: `"site=old"`},
			{Name: "www." + ownDomain + ".", Type: dnszone.TypeCNAME, TTL: 3600, Data: ownDomain + "."},
		}},
		templates: &templates{byKey: map[string]*dctemplate.Template{}},
		keys:      &resolver{records: map[string][]string{}},
		now:       time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
		log:       &bytes.Buffer{},
	}
	f.templates.set(t, "web", webTemplate)

	h, err := connect.New(ownConfig(t, f, base))
	if err != nil {
		t.Fatal(err)
	}

	f.handler = h

	return f
}

func (f *ownFixture) get(t *testing.T, target string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, http.NoBody)
	for _, c := range cookies {
		req.AddCookie(c)
	}

	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)

	return rec
}

// start sends an apply request and returns the flow cookie and the state
// it sends to the DNS provider.
func (f *ownFixture) start(t *testing.T, query string) (*http.Cookie, string) {
	t.Helper()

	resp := f.get(t, ownApply+"?"+query)
	if resp.Code != http.StatusFound {
		t.Fatalf("apply: status %d; want 302\n%s", resp.Code, resp.Body)
	}

	loc, err := url.Parse(resp.Header().Get("Location"))
	if err != nil || loc.Host != "signin.example" {
		t.Fatalf("apply sent the user to %q", resp.Header().Get("Location"))
	}

	if cc := resp.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("apply: Cache-Control %q", cc)
	}

	cookies := resp.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("apply set %d cookies; want 1", len(cookies))
	}

	return cookies[0], loc.Query().Get("state")
}

func TestOwnSettings(t *testing.T) {
	f := newOwnFixture(t)

	for domain, want := range map[string]string{
		ownDomain: `{"nameServers":["ns1.fake-dns.example","ns2.fake-dns.example"],"providerDisplayName":"Fake DNS via Seamless Connect",` +
			`"providerId":"seamlessconnect.org","providerName":"Seamless Connect","urlAPI":"https://connect.example.org","urlSyncUX":"https://connect.example.org/sync"}`,
		testDomain: `{"providerDisplayName":"Fake DNS via Seamless Connect",` +
			`"providerId":"seamlessconnect.org","providerName":"Seamless Connect","urlAPI":"https://connect.example.org","urlSyncUX":"https://connect.example.org/sync"}`,
	} {
		resp := f.get(t, "/v2/"+domain+"/settings")
		if resp.Code != http.StatusOK || resp.Body.String() != want || resp.Header().Get("Content-Type") != "application/json" {
			t.Errorf("%s: %d %s %s\nwant %s", domain, resp.Code, resp.Header().Get("Content-Type"), resp.Body, want)
		}
	}

	if resp := f.get(t, "/v2/example.net/settings"); resp.Code != http.StatusNotFound {
		t.Errorf("a domain no driver claims: %d; want 404", resp.Code)
	}

	if !strings.Contains(f.log.String(), `"dnsProvider":"seamlessconnect.org","driver":"fake"`) {
		t.Errorf("log does not name the driver:\n%s", f.log)
	}

	for line := range strings.Lines(f.log.String()) {
		if strings.Contains(line, `"driver":"fake"`) && strings.Contains(line, `"error"`) {
			t.Errorf("log has the discovery error of a claimed domain: %s", line)
		}
	}

	if !strings.Contains(f.log.String(), `"claim":"no claim"`) {
		t.Errorf("log does not say no driver claims example.net:\n%s", f.log)
	}
}

func TestOwnSettingsOnlyWithoutRecord(t *testing.T) {
	f := &ownFixture{driver: &driver{id: "fake", base: base}, templates: &templates{}, log: &bytes.Buffer{}}
	cfg := ownConfig(t, f, base)

	// The record lookup fails: discovery cannot tell that there is no
	// provider, so no driver steps in.
	cfg.Discovery = &discovery.Client{Resolver: failingResolver{}, HTTP: &provider{}}

	h, err := connect.New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	f.handler = h

	if resp := f.get(t, "/v2/"+ownDomain+"/settings"); resp.Code != http.StatusBadGateway {
		t.Errorf("status %d; want 502", resp.Code)
	}
}

// failingResolver fails every lookup as a broken name server does.
type failingResolver struct{}

func (failingResolver) LookupTXT(context.Context, string) ([]string, error) {
	return nil, &net.DNSError{Err: "server misbehaving", IsTemporary: true}
}

func TestOwnSupported(t *testing.T) {
	f := newOwnFixture(t)
	f.templates.set(t, "blocked", `{"providerId":"service.example","providerName":"S","serviceId":"blocked","serviceName":"S",
		"syncBlock":true,"records":[{"type":"A","host":"@","pointsTo":"192.0.2.1","ttl":300}]}`)
	f.templates.set(t, "redirect", `{"providerId":"service.example","providerName":"S","serviceId":"redirect","serviceName":"S",
		"records":[{"type":"REDIR301","host":"@","target":"https://www.example.org"}]}`)
	f.templates.set(t, "redirect302", `{"providerId":"service.example","providerName":"S","serviceId":"redirect302","serviceName":"S",
		"records":[{"type":"REDIR302","host":"@","target":"https://www.example.org"}]}`)

	for target, want := range map[string]int{
		ownSupport: http.StatusOK,
		"/v2/domainTemplates/providers/service.example/services/nope":        http.StatusNotFound,
		"/v2/domainTemplates/providers/service.example/services/blocked":     http.StatusNotFound,
		"/v2/domainTemplates/providers/service.example/services/redirect":    http.StatusNotFound,
		"/v2/domainTemplates/providers/service.example/services/redirect302": http.StatusNotFound,
	} {
		if resp := f.get(t, target); resp.Code != want {
			t.Errorf("%s: %d; want %d", target, resp.Code, want)
		}
	}

	f.templates.err = registry.ErrFetch

	if resp := f.get(t, ownSupport); resp.Code != http.StatusServiceUnavailable {
		t.Errorf("templates unavailable: %d; want 503", resp.Code)
	}
}

func TestWithoutDrivers(t *testing.T) {
	f := newFixture(t)

	for _, target := range []string{ownSupport, "/oauth/fake/callback?code=x&state=y"} {
		if resp := f.get(t, target); resp.Code != http.StatusNotFound {
			t.Errorf("%s: %d; want 404", target, resp.Code)
		}
	}

	f.resolver.records = map[string][]string{}

	if resp := f.get(t, "/v2/"+ownDomain+"/settings"); resp.Code != http.StatusNotFound {
		t.Errorf("settings: %d; want 404", resp.Code)
	}
}

func TestOwnFlow(t *testing.T) {
	f := newOwnFixture(t)

	cookie, state := f.start(t, "domain="+ownDomain+"&ip=192.0.2.10&id=new")

	if cookie.Name != "__Host-seamless-flow" || cookie.Path != "/" || !cookie.Secure || !cookie.HttpOnly ||
		cookie.SameSite != http.SameSiteLaxMode || cookie.MaxAge != 600 || cookie.Domain != "" {
		t.Errorf("cookie %+v", cookie)
	}

	if len(state) < 20 || strings.Contains(cookie.Value, state) {
		t.Errorf("state %q; cookie %q", state, cookie.Value)
	}

	resp := f.get(t, "/oauth/fake/callback?code=granted&state="+url.QueryEscape(state), cookie)
	if resp.Code != http.StatusOK {
		t.Fatalf("callback: %d\n%s", resp.Code, resp.Body)
	}

	if got := strings.Join(f.driver.asked, " "); got != "granted "+state+" "+ownDomain {
		t.Errorf("Zone was asked %q", got)
	}

	// The verifier is new for the sign-in, PKCE's 43 to 128 characters,
	// and the same at both ends; it never leaves the cookie otherwise.
	v := f.driver.verifiers
	if len(v) != 2 || v[0] != v[1] || len(v[0]) < 43 || len(v[0]) > 128 || v[0] == state || strings.Contains(cookie.Value, v[0]) {
		t.Errorf("verifiers %q", v)
	}

	if len(f.driver.zones) != 1 || f.driver.zones[0] != ownDomain {
		t.Errorf("signed in for zones %q; want %s", f.driver.zones, ownDomain)
	}

	if _, again := f.start(t, "domain="+ownDomain+"&ip=192.0.2.10&id=new"); len(f.driver.verifiers) != 3 || f.driver.verifiers[2] == v[0] || again == state {
		t.Errorf("a second sign-in reused the verifier or state: %q", f.driver.verifiers)
	}

	page := resp.Body.String()
	for _, want := range []string{
		"<title>Review the changes · Seamless Connect</title>",
		"<h1>Review the changes<em>.</em></h1>",
		"<p class=\"idea\">Example Web wants to change the DNS of example.org. Check every record below before anything is applied.</p>",
		"<dd>Example Web<small>Example Service</small></dd>",
		"<dd><code>example.org</code></dd>",
		"<dd>Fake DNS</dd>",
		"<dd>Read once<small>None kept</small></dd>",
		"2 records to replace.",
		"@ is example.org. Every other record stays as it is.",
		"<tr><td class=\"c-change\"><span class=\"pill warn\">replace</span></td><td class=\"c-type\">A</td><td class=\"c-name\">@</td>" +
			"<td class=\"old\">198.51.100.7<span class=\"ttl\">TTL 3600</span></td><td class=\"c-ar\" aria-hidden=\"true\">→</td>" +
			"<td class=\"new\">192.0.2.10<span class=\"ttl\">TTL 1800</span></td></tr>",
		"<td class=\"old\">&#34;site=old&#34;<span class=\"ttl\">TTL 3600</span></td>",
		"<td class=\"new\">&#34;site=new&#34;<span class=\"ttl\">TTL 1800</span></td>",
		"<b>Nothing has changed yet.</b> Applying changes comes later; for now this is a preview. You can close this page.",
		`<meta name="robots" content="noindex">`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("preview lacks %s", want)
		}
	}

	if strings.Contains(page, "www") {
		t.Error("preview shows a record the template does not touch")
	}

	gone := resp.Result().Cookies()
	if len(gone) != 1 || gone[0].Name != cookie.Name || gone[0].MaxAge >= 0 || gone[0].Path != "/" || !gone[0].Secure {
		t.Errorf("callback cookies %+v; want the flow cookie deleted", gone)
	}

	for name, want := range map[string]string{
		"Cache-Control":           "no-store",
		"Content-Security-Policy": "default-src 'none'",
		"Referrer-Policy":         "no-referrer",
	} {
		if !strings.HasPrefix(resp.Header().Get(name), want) {
			t.Errorf("%s: %q", name, resp.Header().Get(name))
		}
	}

	if !strings.Contains(f.log.String(), `"outcome":"preview","added":2,"deleted":2`) {
		t.Errorf("log:\n%s", f.log)
	}
}

func TestOwnFlowNothingToChange(t *testing.T) {
	f := newOwnFixture(t)
	f.driver.zone = []dnszone.Record{
		{Name: ownDomain + ".", Type: dnszone.TypeA, TTL: 1800, Data: "192.0.2.10"},
		{Name: ownDomain + ".", Type: dnszone.TypeTXT, TTL: 1800, Data: `"site=new"`},
	}

	cookie, state := f.start(t, "domain="+ownDomain+"&ip=192.0.2.10&id=new")

	resp := f.get(t, "/oauth/fake/callback?code=granted&state="+state, cookie)
	if b := resp.Body.String(); resp.Code != http.StatusOK || !strings.Contains(b, "Nothing to change.") || !strings.Contains(b, "example.org already has every record Example Web needs.") ||
		!strings.Contains(b, "Nothing to apply.") || strings.Contains(b, "<table") || strings.Contains(b, "Below is every change") {
		t.Errorf("%d\n%s", resp.Code, b)
	}
}

func TestOwnFlowOneRecord(t *testing.T) {
	f := newOwnFixture(t)
	f.driver.zone = []dnszone.Record{{Name: ownDomain + ".", Type: dnszone.TypeA, TTL: 1800, Data: "192.0.2.10"}}

	cookie, state := f.start(t, "domain="+ownDomain+"&ip=192.0.2.10&id=new")

	resp := f.get(t, "/oauth/fake/callback?code=granted&state="+state, cookie)
	if b := resp.Body.String(); !strings.Contains(b, "1 record to add.") || strings.Contains(b, "pill warn") || strings.Contains(b, "pill bad") {
		t.Errorf("%d\n%s", resp.Code, b)
	}
}

func TestOwnFlowReturn(t *testing.T) {
	const back = "&redirect_uri=https%3A%2F%2Fapp.service.example%2Fdone&state=s1"

	for name, tt := range map[string]struct {
		redirectDomain string
		want           string
	}{
		"listed": {`"syncRedirectDomain": "service.example",`,
			`<a class="btn btn-pri" href="https://app.service.example/done?error=access_denied&amp;error_description=read_only%3A&#43;Seamless&#43;Connect&#43;does&#43;not&#43;apply&#43;changes&#43;yet&amp;state=s1">Return to Example Web <span class="ar" aria-hidden="true">→</span></a>`},
		"not listed": {`"syncRedirectDomain": "other.example",`, "for now this is a preview. You can close this page."},
		"none":       {"", "for now this is a preview. You can close this page."},
	} {
		t.Run(name, func(t *testing.T) {
			f := newOwnFixture(t)
			f.templates.set(t, "web", strings.Replace(webTemplate, `"serviceName": "Example Web",`, `"serviceName": "Example Web", `+tt.redirectDomain, 1))

			cookie, state := f.start(t, "domain="+ownDomain+"&ip=192.0.2.10&id=new"+back)

			b := f.get(t, "/oauth/fake/callback?code=granted&state="+state, cookie).Body.String()
			if !strings.Contains(b, tt.want) {
				t.Errorf("page lacks %s\n%s", tt.want, b)
			}

			if strings.Contains(b, "btn-pri") != (tt.redirectDomain == `"syncRedirectDomain": "service.example",`) {
				t.Error("return button shown wrongly")
			}
		})
	}
}

func TestOwnPageReturn(t *testing.T) {
	const (
		query  = "domain=" + ownDomain + "&ip=192.0.2.10&id=new"
		back   = "&redirect_uri=https%3A%2F%2Fapp.service.example%2Fdone&state=s1"
		listed = `"serviceName": "Example Web", "syncRedirectDomain": "service.example",`
		done   = "https://app.service.example/done?"
	)

	tests := []struct {
		name string
		// template replaces the service name in the template.
		template string
		// apply is the query of an apply that fails; when it is "", the
		// apply works and the callback fails, through setup and target.
		apply  string
		setup  func(f *ownFixture)
		target string
		// location is where the user goes; when it is "", they get a page
		// that says says.
		location string
		says     string
	}{
		{name: "declined", template: listed, target: "error=access_denied",
			location: done + "error=access_denied&error_description=user_cancel%3A+access+not+given&state=s1"},
		{name: "sign-in failed", template: listed, target: "error=invalid_authorization_details",
			location: done + "error=temporarily_unavailable&error_description=sign-in+failed&state=s1"},
		{name: "zone not in the account", template: listed, target: "code=c",
			setup:    func(f *ownFixture) { f.driver.err = dcprovider.ErrZoneNotFound },
			location: done + "error=access_denied&error_description=no+access+to+the+domain&state=s1"},
		{name: "provider failed", template: listed, target: "code=c",
			setup:    func(f *ownFixture) { f.driver.err = dcprovider.ErrRateLimited },
			location: done + "error=temporarily_unavailable&error_description=provider+failed&state=s1"},
		{name: "not listed", template: `"serviceName": "Example Web", "syncRedirectDomain": "other.example",`, target: "error=access_denied",
			says: `<div><dt>domain</dt><dd><code>example.org</code></dd></div>
    <div><dt>service</dt><dd>Example Web</dd></div>
    <div><dt>DNS provider</dt><dd>Fake DNS</dd></div>`},
		{name: "expired", template: listed, target: "code=c",
			setup: func(f *ownFixture) { f.now = f.now.Add(time.Hour) },
			says: `<dl class="facts boxed">
    <div><dt>DNS provider</dt><dd>Fake DNS</dd></div>
    </dl>`},
		{name: "invalid link", template: listed, apply: "domain=" + ownDomain + "&ip=nope&id=new",
			location: done + "error=invalid_request&error_description=invalid+link&state=s1"},
		{name: "unsigned, listed", template: listed + ` "syncPubKeyDomain": "keys.example",`, apply: query,
			location: done + "error=invalid_request&error_description=invalid+link&state=s1"},
		{name: "unsigned, not listed", template: `"serviceName": "Example Web", "syncPubKeyDomain": "keys.example",`, apply: query,
			says: "signature is not valid"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newOwnFixture(t)
			f.templates.set(t, "web", strings.Replace(webTemplate, `"serviceName": "Example Web",`, tt.template, 1))

			var resp *httptest.ResponseRecorder

			if tt.apply != "" {
				resp = f.get(t, ownApply+"?"+tt.apply+back)
			} else {
				cookie, state := f.start(t, query+back)
				if tt.setup != nil {
					tt.setup(f)
				}

				resp = f.get(t, "/oauth/fake/callback?"+tt.target+"&state="+url.QueryEscape(state), cookie)
			}

			if got := resp.Header().Get("Location"); got != tt.location {
				t.Errorf("Location %q; want %q", got, tt.location)
			}

			if tt.location != "" {
				if resp.Code != http.StatusFound || resp.Header().Get("Cache-Control") != "no-store" {
					t.Errorf("status %d, Cache-Control %q; want 302 and no-store", resp.Code, resp.Header().Get("Cache-Control"))
				}

				if !strings.Contains(f.log.String(), `"returned":true`) {
					t.Errorf("log lacks the return:\n%s", f.log)
				}
			} else if b := resp.Body.String(); !strings.Contains(b, tt.says) {
				t.Errorf("page lacks %s\n%s", tt.says, b)
			}

			// Only a template that needs a signature has keys to look up.
			if signed := strings.Contains(tt.template, "syncPubKeyDomain"); !signed && f.keys.lookups != 0 {
				t.Errorf("%d key lookups for an unsigned template", f.keys.lookups)
			}
		})
	}
}

// TestOwnSignedReturn checks that a signed request, once its signature is
// verified, may send the user to any redirect_uri.
func TestOwnSignedReturn(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	const query = "domain=" + ownDomain + "&ip=192.0.2.10&id=new&redirect_uri=https%3A%2F%2Fanywhere.example%2F&state=s1"

	sign := func(t *testing.T, query string) string {
		t.Helper()

		signed, err := signature.SignQuery(priv, "_dck1", query)
		if err != nil {
			t.Fatal(err)
		}

		return signed
	}

	newFixture := func(t *testing.T) *ownFixture {
		t.Helper()

		f := newOwnFixture(t)
		f.keys.records["_dck1.keys.example."] = []string{"p=0,a=RS256,d=" + base64.StdEncoding.EncodeToString(der)}
		f.templates.set(t, "web", strings.Replace(webTemplate, `"serviceName": "Example Web",`,
			`"serviceName": "Example Web", "syncPubKeyDomain": "keys.example",`, 1))

		return f
	}

	t.Run("declined", func(t *testing.T) {
		f := newFixture(t)
		cookie, state := f.start(t, sign(t, query))

		resp := f.get(t, "/oauth/fake/callback?error=access_denied&state="+url.QueryEscape(state), cookie)
		if got, want := resp.Header().Get("Location"), "https://anywhere.example/?error=access_denied&error_description=user_cancel%3A+access+not+given&state=s1"; got != want {
			t.Errorf("Location %q; want %q", got, want)
		}
	})

	t.Run("preview", func(t *testing.T) {
		f := newFixture(t)
		cookie, state := f.start(t, sign(t, query))

		b := f.get(t, "/oauth/fake/callback?code=c&state="+url.QueryEscape(state), cookie).Body.String()
		if !strings.Contains(b, `<a class="btn btn-pri" href="https://anywhere.example/?error=access_denied&amp;`) {
			t.Errorf("page lacks the return button\n%s", b)
		}
	})

	t.Run("invalid value", func(t *testing.T) {
		f := newFixture(t)

		// The signature is valid; the value is not.
		resp := f.get(t, ownApply+"?"+sign(t, strings.Replace(query, "192.0.2.10", "nope", 1)))
		if got, want := resp.Header().Get("Location"), "https://anywhere.example/?error=invalid_request&error_description=invalid+link&state=s1"; got != want {
			t.Errorf("Location %q; want %q", got, want)
		}
	})

	t.Run("bad signature", func(t *testing.T) {
		f := newFixture(t)

		resp := f.get(t, ownApply+"?"+strings.Replace(sign(t, query), "192.0.2.10", "192.0.2.11", 1))
		if resp.Code != http.StatusBadRequest || resp.Header().Get("Location") != "" {
			t.Errorf("status %d, Location %q; want 400 and none", resp.Code, resp.Header().Get("Location"))
		}
	})

	t.Run("template signed since", func(t *testing.T) {
		// An unsigned request whose template needs a signature by the time
		// the user is back is not signed.
		f := newFixture(t)
		f.templates.set(t, "web", webTemplate)
		cookie, state := f.start(t, query)
		f.templates.set(t, "web", strings.Replace(webTemplate, `"serviceName": "Example Web",`,
			`"serviceName": "Example Web", "syncPubKeyDomain": "keys.example",`, 1))

		resp := f.get(t, "/oauth/fake/callback?error=access_denied&state="+url.QueryEscape(state), cookie)
		if resp.Header().Get("Location") != "" || !strings.Contains(resp.Body.String(), "Access not given") {
			t.Errorf("Location %q; want a page", resp.Header().Get("Location"))
		}
	})

	t.Run("too long", func(t *testing.T) {
		f := newFixture(t)

		resp := f.get(t, ownApply+"?"+sign(t, query+"&pad="+strings.Repeat("x", 3000)))
		if got, want := resp.Header().Get("Location"), "https://anywhere.example/?error=invalid_request&error_description=link+too+long&state=s1"; got != want {
			t.Errorf("Location %q; want %q", got, want)
		}
	})
}

func TestOwnFlowReplaceSameTTL(t *testing.T) {
	f := newOwnFixture(t)
	f.driver.zone = []dnszone.Record{{Name: ownDomain + ".", Type: dnszone.TypeA, TTL: 1800, Data: "198.51.100.7"}}

	cookie, state := f.start(t, "domain="+ownDomain+"&ip=192.0.2.10&id=new")

	resp := f.get(t, "/oauth/fake/callback?code=granted&state="+state, cookie)

	want := `<td class="old">198.51.100.7<span class="ttl">TTL 1800</span></td>`
	if b := resp.Body.String(); !strings.Contains(b, want) || !strings.Contains(b, "1 record to add, 1 to replace.") {
		t.Errorf("%d; want %s\n%s", resp.Code, want, b)
	}
}

func TestOwnFlowTestDomain(t *testing.T) {
	f := newOwnFixture(t)

	cookie, state := f.start(t, "domain=SC-Fake-Zone.example&ip=192.0.2.10&id=new")

	f.get(t, "/oauth/fake/callback?code=granted&state="+state, cookie)

	if len(f.driver.asked) != 3 || f.driver.asked[2] != testDomain {
		t.Errorf("Zone was asked %q; want the zone in lower case", f.driver.asked)
	}
}

func TestOwnFlowSignInUnavailable(t *testing.T) {
	f := newOwnFixture(t)
	f.driver.authErr = errors.New("no sign-in")

	resp := f.get(t, ownApply+"?domain="+ownDomain+"&ip=192.0.2.10&id=new")
	if resp.Code != http.StatusInternalServerError || len(resp.Result().Cookies()) != 0 {
		t.Errorf("status %d, cookies %v; want 500 and none", resp.Code, resp.Result().Cookies())
	}
}

func TestOwnWithoutTestDomains(t *testing.T) {
	f := &ownFixture{driver: &driver{id: "fake", base: base}, templates: &templates{byKey: map[string]*dctemplate.Template{}}, log: &bytes.Buffer{}}
	cfg := ownConfig(t, f, base)
	cfg.TestDomains = false

	h, err := connect.New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	f.handler = h

	if resp := f.get(t, "/v2/"+testDomain+"/settings"); resp.Code != http.StatusNotFound {
		t.Errorf("test domain without TestDomains: %d; want 404", resp.Code)
	}

	if resp := f.get(t, "/v2/"+ownDomain+"/settings"); resp.Code != http.StatusOK {
		t.Errorf("domain by name servers: %d; want 200", resp.Code)
	}
}

func TestOwnAssets(t *testing.T) {
	f := newOwnFixture(t)

	if resp := f.get(t, "/assets/seamless.css"); resp.Code != http.StatusOK {
		t.Errorf("seamless.css: %d", resp.Code)
	}

	if resp := f.get(t, "/assets/nope.css"); resp.Code != http.StatusNotFound {
		t.Errorf("nope.css: %d; want 404", resp.Code)
	}
}

func TestOwnFlowLocalhost(t *testing.T) {
	f := &ownFixture{driver: &driver{id: "fake", base: "http://localhost:8090"}, templates: &templates{byKey: map[string]*dctemplate.Template{}}, log: &bytes.Buffer{}}
	f.templates.set(t, "web", webTemplate)

	h, err := connect.New(ownConfig(t, f, "http://localhost:8090"))
	if err != nil {
		t.Fatal(err)
	}

	f.handler = h

	cookie, state := f.start(t, "domain="+ownDomain+"&ip=192.0.2.10&id=new")
	if cookie.Name != "seamless-flow" || cookie.Secure {
		t.Errorf("cookie over http %+v", cookie)
	}

	if resp := f.get(t, "/oauth/fake/callback?code=granted&state="+state, cookie); resp.Code != http.StatusOK {
		t.Errorf("callback: %d", resp.Code)
	}
}

func TestOwnApplyPages(t *testing.T) {
	const ok = "domain=" + ownDomain + "&ip=192.0.2.10&id=new"

	tests := []struct {
		name   string
		target string
		setup  func(f *ownFixture)
		want   int
		says   string
		kind   string
	}{
		{name: "unknown template", target: "/sync/v2/domainTemplates/providers/service.example/services/nope/apply?" + ok,
			want: http.StatusNotFound, says: "does not support this service", kind: `"outcome":"template not supported"`},
		{name: "redirect template", target: "/sync/v2/domainTemplates/providers/service.example/services/redirect/apply?" + ok,
			setup: func(f *ownFixture) {
				f.templates.byKey["service.example/redirect"] = &dctemplate.Template{Records: []dctemplate.Record{{Type: dnszone.TypeREDIR301}}}
			},
			want: http.StatusNotFound, says: "does not support this service", kind: `"unsupported":"redirect"`},
		{name: "templates unavailable", target: ownApply + "?" + ok, setup: func(f *ownFixture) { f.templates.err = registry.ErrFetch },
			want: http.StatusServiceUnavailable, says: "could not load", kind: `"outcome":"templates unavailable"`},
		{name: "missing value", target: ownApply + "?domain=" + ownDomain + "&ip=192.0.2.10",
			want: http.StatusBadRequest, says: "lacks a value", kind: `"error":"missing parameter"`},
		{name: "invalid value", target: ownApply + "?domain=" + ownDomain + "&ip=nope&id=new",
			want: http.StatusBadRequest, says: "A value in the link is not valid", kind: `"error":"invalid data"`},
		{name: "value twice", target: ownApply + "?" + ok + "&ip=192.0.2.11",
			want: http.StatusBadRequest, says: "A value in the link is not valid", kind: `"error":"invalid query"`},
		{name: "critical extension", target: ownApply + "?" + ok + "&vnd.example.dryRun=1&crit=vnd.example.dryRun",
			want: http.StatusBadRequest, says: "a feature that Seamless Connect does not support", kind: `"error":"critical parameter"`},
		{name: "bad escape", target: ownApply + "?" + ok + "&x=%zz",
			want: http.StatusBadRequest, says: "A value in the link is not valid", kind: `"error":"invalid query"`},
		{name: "unknown group", target: ownApply + "?" + ok + "&groupId=nope",
			want: http.StatusBadRequest, says: "does not work with this service", kind: `"error":"group id"`},
		{name: "host required", target: ownApply + "?" + ok,
			setup: func(f *ownFixture) {
				f.templates.set(t, "web", strings.Replace(webTemplate, `"serviceName": "Example Web",`, `"serviceName": "Example Web", "hostRequired": true,`, 1))
			},
			want: http.StatusBadRequest, says: "needs a host", kind: `"error":"host required"`},
		{name: "unsigned", target: ownApply + "?" + ok,
			setup: func(f *ownFixture) {
				f.templates.set(t, "web", strings.Replace(webTemplate, `"serviceName": "Example Web",`, `"serviceName": "Example Web", "syncPubKeyDomain": "keys.example",`, 1))
			},
			want: http.StatusBadRequest, says: "signature is not valid", kind: `"error":"signature"`},
		{name: "too long", target: ownApply + "?" + ok + "&pad=" + strings.Repeat("x", 3000),
			want: http.StatusBadRequest, says: "too long", kind: `"outcome":"link too long"`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newOwnFixture(t)
			if tt.setup != nil {
				tt.setup(f)
			}

			resp := f.get(t, tt.target)
			if resp.Code != tt.want || resp.Header().Get("Location") != "" || len(resp.Result().Cookies()) != 0 {
				t.Errorf("status %d, Location %q, cookies %v; want %d, none and none",
					resp.Code, resp.Header().Get("Location"), resp.Result().Cookies(), tt.want)
			}

			if b := resp.Body.String(); !strings.Contains(b, tt.says) {
				t.Errorf("page does not say %q:\n%s", tt.says, b)
			}

			if !strings.Contains(f.log.String(), tt.kind) {
				t.Errorf("log lacks %s:\n%s", tt.kind, f.log)
			}
		})
	}
}

func TestOwnApplyLongestLink(t *testing.T) {
	f := newOwnFixture(t)

	// The longest pad that fits; one more byte does not.
	n := 1
	for ; ; n++ {
		resp := f.get(t, ownApply+"?domain="+ownDomain+"&ip=192.0.2.10&id=new&pad="+strings.Repeat("x", n))
		if resp.Code != http.StatusFound {
			break
		}

		if c := resp.Result().Cookies()[0]; len(c.Name)+len(c.Value) > 4000 {
			t.Fatalf("a cookie of %d bytes", len(c.Name)+len(c.Value))
		}
	}

	// The cookie also holds the state and the PKCE verifier, so a link
	// keeps about 2,750 bytes of its own.
	if n < 2700 {
		t.Errorf("links fit up to a pad of %d bytes; want about 2,750", n-1)
	}
}

func TestOwnCallbackPages(t *testing.T) {
	const query = "domain=" + ownDomain + "&ip=192.0.2.10&id=new"

	tests := []struct {
		name  string
		setup func(f *ownFixture)
		// target returns the callback URL and its cookies, from the
		// cookie and state of an apply.
		target func(c *http.Cookie, state string) (string, []*http.Cookie)
		want   int
		says   string
		kind   string
		zone   bool // Zone is called
	}{
		{name: "no cookie", target: func(_ *http.Cookie, state string) (string, []*http.Cookie) {
			return "/oauth/fake/callback?code=c&state=" + state, nil
		}, want: http.StatusBadRequest, says: "This sign-in has expired", kind: `"flow":"no cookie"`},
		{name: "other state", target: func(c *http.Cookie, _ string) (string, []*http.Cookie) {
			return "/oauth/fake/callback?code=c&state=other", []*http.Cookie{c}
		}, want: http.StatusBadRequest, says: "This sign-in has expired", kind: `"flow":"state mismatch"`},
		{name: "no state", target: func(c *http.Cookie, _ string) (string, []*http.Cookie) {
			return "/oauth/fake/callback?code=c", []*http.Cookie{c}
		}, want: http.StatusBadRequest, says: "This sign-in has expired", kind: `"flow":"state mismatch"`},
		{name: "state with a byte more", target: func(c *http.Cookie, state string) (string, []*http.Cookie) {
			return "/oauth/fake/callback?code=c&state=" + state + "A", []*http.Cookie{c}
		}, want: http.StatusBadRequest, says: "This sign-in has expired", kind: `"flow":"state mismatch"`},
		{name: "expired", setup: func(f *ownFixture) { f.now = f.now.Add(10 * time.Minute) },
			target: func(c *http.Cookie, state string) (string, []*http.Cookie) {
				return "/oauth/fake/callback?code=c&state=" + state, []*http.Cookie{c}
			}, want: http.StatusBadRequest, says: "longer than 10 minutes", kind: `"flow":"expired"`},
		{name: "just in time", setup: func(f *ownFixture) { f.now = f.now.Add(10*time.Minute - time.Millisecond) },
			target: func(c *http.Cookie, state string) (string, []*http.Cookie) {
				return "/oauth/fake/callback?code=c&state=" + state, []*http.Cookie{c}
			}, want: http.StatusOK, says: "Review the changes", zone: true},
		{name: "tampered", target: func(c *http.Cookie, state string) (string, []*http.Cookie) {
			v := []byte(c.Value)
			v[len(v)/2] ^= 1

			return "/oauth/fake/callback?code=c&state=" + state, []*http.Cookie{{Name: c.Name, Value: string(v)}}
		}, want: http.StatusBadRequest, says: "This sign-in has expired", kind: `"flow":"does not open"`},
		{name: "another driver", target: func(c *http.Cookie, state string) (string, []*http.Cookie) {
			return "/oauth/other/callback?code=c&state=" + state, []*http.Cookie{c}
		}, want: http.StatusBadRequest, says: "This sign-in has expired", kind: `"flow":"not for this driver"`},
		{name: "unknown driver", target: func(c *http.Cookie, state string) (string, []*http.Cookie) {
			return "/oauth/nope/callback?code=c&state=" + state, []*http.Cookie{c}
		}, want: http.StatusNotFound, says: "404 page not found"},
		{name: "declined without a cookie", target: func(_ *http.Cookie, state string) (string, []*http.Cookie) {
			return "/oauth/fake/callback?error=access_denied&state=" + state, nil
		}, want: http.StatusBadRequest, says: "This sign-in has expired", kind: `"flow":"no cookie"`},
		{name: "declined", target: func(c *http.Cookie, state string) (string, []*http.Cookie) {
			return "/oauth/fake/callback?error=access_denied&state=" + state, []*http.Cookie{c}
		}, want: http.StatusOK, says: "You did not give Seamless Connect access to your Fake DNS account", kind: `"outcome":"declined"`},
		{name: "refused by the provider", target: func(c *http.Cookie, state string) (string, []*http.Cookie) {
			return "/oauth/fake/callback?error=invalid_authorization_details&state=" + state, []*http.Cookie{c}
		}, want: http.StatusBadGateway, says: "Fake DNS could not sign you in", kind: `"providerError":"invalid_authorization_details"`},
		{name: "unknown provider error", target: func(c *http.Cookie, state string) (string, []*http.Cookie) {
			return "/oauth/fake/callback?error=%3Cscript%3E&state=" + state, []*http.Cookie{c}
		}, want: http.StatusBadGateway, says: "try again in a few minutes", kind: `"providerError":"other"`},
		{name: "no code", target: func(c *http.Cookie, state string) (string, []*http.Cookie) {
			return "/oauth/fake/callback?state=" + state, []*http.Cookie{c}
		}, want: http.StatusBadRequest, says: "sent you back without access", kind: `"outcome":"sign-in refused"`},
		{name: "zone not in the account", setup: func(f *ownFixture) { f.driver.err = dcprovider.ErrZoneNotFound },
			target: callback, want: http.StatusNotFound, says: "does not hold example.org", kind: `"error":"zone not found"`, zone: true},
		{name: "sign-in refused", setup: func(f *ownFixture) { f.driver.err = dcprovider.ErrUnauthorized },
			target: callback, want: http.StatusBadRequest, says: "Fake DNS did not accept the sign-in", kind: `"error":"unauthorized"`, zone: true},
		{name: "provider failed", setup: func(f *ownFixture) { f.driver.err = dcprovider.ErrRateLimited },
			target: callback, want: http.StatusBadGateway, says: "could not read the DNS of example.org at Fake DNS", kind: `"error":"rate limited"`, zone: true},
		{name: "provider failed, in detail", setup: func(f *ownFixture) {
			f.driver.err = fmt.Errorf("fake: records of EXAMPLE.org: %w: status 402", dcprovider.ErrAPI)
		}, target: callback, want: http.StatusBadGateway, says: "could not read the DNS",
			kind: `"error":"API failed","errorDetail":"fake: records of <domain>: provider: API request failed: status 402"`, zone: true},
		{name: "template gone", setup: func(f *ownFixture) { delete(f.templates.byKey, "service.example/web") },
			target: callback, want: http.StatusNotFound, says: "does not support this service", kind: `"outcome":"template not supported"`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newOwnFixture(t)

			cookie, state := f.start(t, query)
			if tt.setup != nil {
				tt.setup(f)
			}

			target, cookies := tt.target(cookie, url.QueryEscape(state))

			resp := f.get(t, target, cookies...)
			if resp.Code != tt.want {
				t.Errorf("status %d; want %d\n%s", resp.Code, tt.want, resp.Body)
			}

			if b := resp.Body.String(); !strings.Contains(b, tt.says) {
				t.Errorf("page does not say %q:\n%s", tt.says, b)
			}

			if tt.kind != "" && !strings.Contains(f.log.String(), tt.kind) {
				t.Errorf("log lacks %s:\n%s", tt.kind, f.log)
			}

			if strings.Contains(strings.ToLower(f.log.String()), "example.org") {
				t.Errorf("log holds the domain:\n%s", f.log)
			}

			if called := len(f.driver.asked) > 0; called != tt.zone {
				t.Errorf("Zone called: %v; want %v", called, tt.zone)
			}

			if tt.want != http.StatusNotFound || tt.zone {
				if c := resp.Result().Cookies(); len(c) != 1 || c[0].MaxAge >= 0 {
					t.Errorf("cookies %+v; want the flow cookie deleted", c)
				}
			}
		})
	}
}

// callback is the callback URL of a successful sign-in.
func callback(c *http.Cookie, state string) (string, []*http.Cookie) {
	return "/oauth/fake/callback?code=c&state=" + state, []*http.Cookie{c}
}

func TestOwnConfig(t *testing.T) {
	tests := []struct {
		name   string
		change func(cfg *connect.Config)
	}{
		{"no NameServers", func(cfg *connect.Config) { cfg.NameServers = nil }},
		{"no Templates", func(cfg *connect.Config) { cfg.Templates = nil }},
		{"no Sessions", func(cfg *connect.Config) { cfg.Sessions = nil }},
		{"no Resolver", func(cfg *connect.Config) { cfg.Resolver = nil }},
		{"wrong redirect URL", func(cfg *connect.Config) {
			cfg.Drivers = []connect.Driver{&driver{id: "fake", base: base, redirect: base + "/oauth/fake/callback/"}}
		}},
		{"two drivers for one provider", func(cfg *connect.Config) {
			cfg.Drivers = []connect.Driver{&driver{id: "fake", base: base}, &driver{id: "fake", base: base}}
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &ownFixture{driver: &driver{id: "fake", base: base}, templates: &templates{}, log: &bytes.Buffer{}}
			cfg := ownConfig(t, f, base)
			tt.change(&cfg)

			if _, err := connect.New(cfg); !errors.Is(err, connect.ErrConfig) {
				t.Errorf("New = %v; want ErrConfig", err)
			}
		})
	}
}

func TestBaseURL(t *testing.T) {
	for u, ok := range map[string]bool{
		"https://connect.example.org":   true,
		"http://localhost:8090":         true,
		"http://127.0.0.1:8090/":        true,
		"http://[::1]:8090":             true,
		"http://connect.example.org":    false,
		"http://localhost.example.org":  false,
		"ftp://localhost":               false,
		"https://connect.example.org?x": false,
	} {
		_, err := connect.New(connect.Config{BaseURL: u, Discovery: &discovery.Client{}})
		if (err == nil) != ok {
			t.Errorf("%s: %v", u, err)
		}
	}
}
