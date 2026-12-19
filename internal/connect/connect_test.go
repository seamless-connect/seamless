package connect_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"go.seamlessconnect.org/seamless/dc/discovery"
	"go.seamlessconnect.org/seamless/internal/connect"
)

const base = "https://connect.example.org"

// resolver answers TXT lookups from a map; a missing name does not exist.
// It counts the lookups.
type resolver struct {
	records map[string][]string
	lookups int
	// unbounded counts the lookups made without a deadline.
	unbounded int
}

func (r *resolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	r.lookups++
	if _, ok := ctx.Deadline(); !ok {
		r.unbounded++
	}

	records, ok := r.records[name]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}

	return records, nil
}

type reply struct {
	status int
	body   string
}

// provider answers requests by URL from a map and records the URLs asked
// for. A URL that is not in the map fails as an unreachable host does.
type provider struct {
	replies map[string]reply
	asked   []string
}

func (p *provider) Do(req *http.Request) (*http.Response, error) {
	url := req.URL.String()
	p.asked = append(p.asked, url)

	r, ok := p.replies[url]
	if !ok {
		return nil, errors.New("connection refused")
	}

	return &http.Response{StatusCode: r.status, Body: io.NopCloser(strings.NewReader(r.body)), Request: req}, nil
}

const (
	nativeSettings = "https://dc.example.net/v2/example.com/settings"
	nativeTemplate = "https://api.example.net/dc/v2/domainTemplates/providers/service.example/services/web"
)

// settingsJSON are the settings of the native provider of example.com.
const settingsJSON = `{
	"providerId": "dns.example.net",
	"providerName": "Example DNS",
	"providerDisplayName": "Example DNS Brand",
	"urlSyncUX": "https://connect.example.net/sync",
	"urlAPI": "https://api.example.net/dc",
	"nameServers": ["ns1.example.net", "ns2.example.net"],
	"urlControlPanel": "https://panel.example.net/?domain=%domain%",
	"width": 750
}`

// fixture is the service, with example.com at a native provider that
// supports the template service.example/web.
type fixture struct {
	handler  http.Handler
	resolver *resolver
	provider *provider
	log      *bytes.Buffer
}

func newFixture(t *testing.T) *fixture {
	t.Helper()

	f := &fixture{
		resolver: &resolver{records: map[string][]string{"_domainconnect.example.com.": {"dc.example.net"}}},
		provider: &provider{replies: map[string]reply{
			nativeSettings: {200, settingsJSON},
			nativeTemplate: {200, ""},
		}},
		log: &bytes.Buffer{},
	}

	h, err := connect.New(connect.Config{
		BaseURL:   base + "/",
		Discovery: &discovery.Client{Resolver: f.resolver, HTTP: f.provider},
		Logger:    slog.New(slog.NewJSONHandler(f.log, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	f.handler = h

	return f
}

// get sends a GET request for target, as received from a client, and
// returns the recorded response.
func (f *fixture) get(t *testing.T, target string, header ...string) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, http.NoBody)
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}

	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)

	return rec
}

func TestNew(t *testing.T) {
	d := &discovery.Client{}

	tests := []struct {
		name string
		cfg  connect.Config
	}{
		{"no base URL", connect.Config{Discovery: d}},
		{"http", connect.Config{BaseURL: "http://connect.example.org", Discovery: d}},
		{"relative", connect.Config{BaseURL: "connect.example.org", Discovery: d}},
		{"no host", connect.Config{BaseURL: "https:///connect", Discovery: d}},
		{"query", connect.Config{BaseURL: "https://connect.example.org/?x=1", Discovery: d}},
		{"fragment", connect.Config{BaseURL: "https://connect.example.org/#x", Discovery: d}},
		{"empty query", connect.Config{BaseURL: "https://connect.example.org?", Discovery: d}},
		{"empty fragment", connect.Config{BaseURL: "https://connect.example.org#", Discovery: d}},
		{"user information", connect.Config{BaseURL: "https://user@connect.example.org", Discovery: d}},
		{"no discovery", connect.Config{BaseURL: base}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := connect.New(tt.cfg); !errors.Is(err, connect.ErrConfig) {
				t.Errorf("New error = %v, want ErrConfig", err)
			}
		})
	}

}

func TestNewWithoutLogger(t *testing.T) {
	r := &resolver{}

	h, err := connect.New(connect.Config{BaseURL: base, Discovery: &discovery.Client{Resolver: r, HTTP: &provider{}}})
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v2/example.com/settings", http.NoBody))

	if rec.Code != http.StatusNotFound {
		t.Errorf("status %d, want 404", rec.Code)
	}
}

func TestSettings(t *testing.T) {
	f := newFixture(t)

	resp := f.get(t, "/v2/example.com/settings")
	if resp.Code != http.StatusOK || resp.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("status %d, Content-Type %q", resp.Code, resp.Header().Get("Content-Type"))
	}

	var got map[string]any
	if err := json.Unmarshal(resp.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}

	want := map[string]any{
		"providerId":          "dns.example.net",
		"providerName":        "Example DNS",
		"providerDisplayName": "Example DNS Brand",
		"urlSyncUX":           base + "/sync",
		"urlAPI":              base + "/api/example.com",
		"nameServers":         []any{"ns1.example.net", "ns2.example.net"},
		"urlControlPanel":     "https://panel.example.net/?domain=%domain%",
		"width":               float64(750),
	}

	if !reflect.DeepEqual(got, want) {
		t.Errorf("settings = %v\nwant %v", got, want)
	}
}

func TestSettingsWithoutSyncFlow(t *testing.T) {
	f := newFixture(t)
	f.provider.replies[nativeSettings] = reply{200, `{"providerId": "dns.example.net", "providerName": "Example DNS",
		"urlAPI": "https://api.example.net/dc", "crit": ["urlAPI"], "vnd.example.note": "x"}`}

	var got map[string]any
	if err := json.Unmarshal(f.get(t, "/v2/example.com/settings").Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}

	want := map[string]any{
		"providerId":       "dns.example.net",
		"providerName":     "Example DNS",
		"urlAPI":           base + "/api/example.com",
		"crit":             []any{"urlAPI"},
		"vnd.example.note": "x",
	}

	if !reflect.DeepEqual(got, want) {
		t.Errorf("settings = %v\nwant %v", got, want)
	}
}

func TestSettingsULabel(t *testing.T) {
	f := newFixture(t)
	f.resolver.records["_domainconnect.xn--bcher-kva.example."] = []string{"dc.example.net"}
	f.provider.replies["https://dc.example.net/v2/xn--bcher-kva.example/settings"] = reply{200, settingsJSON}

	var got map[string]any
	if err := json.Unmarshal(f.get(t, "/v2/b%C3%BCcher.example/settings").Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}

	if got["urlAPI"] != base+"/api/xn--bcher-kva.example" {
		t.Errorf("urlAPI = %v", got["urlAPI"])
	}
}

func TestSettingsErrors(t *testing.T) {
	tests := []struct {
		name    string
		target  string
		replace *reply
		want    int
	}{
		{"no record", "/v2/example.net/settings", nil, http.StatusNotFound},
		{"zone not found", "/v2/example.com/settings", &reply{404, ""}, http.StatusNotFound},
		{"provider failure", "/v2/example.com/settings", &reply{500, ""}, http.StatusBadGateway},
		{"invalid settings", "/v2/example.com/settings", &reply{200, `{}`}, http.StatusBadGateway},
		{"invalid domain", "/v2/com/settings", nil, http.StatusBadRequest},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			if tt.replace != nil {
				f.provider.replies[nativeSettings] = *tt.replace
			}

			if resp := f.get(t, tt.target); resp.Code != tt.want {
				t.Errorf("status %d, want %d", resp.Code, tt.want)
			}
		})
	}
}

// TestLoop checks that a request from a Seamless Connect service, made
// because a domain's record points at Seamless itself, ends at once.
func TestLoop(t *testing.T) {
	for _, target := range []string{
		"/v2/example.com/settings",
		"/api/example.com/v2/domainTemplates/providers/service.example/services/web",
	} {
		f := newFixture(t)

		resp := f.get(t, target, "User-Agent", connect.UserAgent)
		if resp.Code != http.StatusNotFound || f.resolver.lookups != 0 {
			t.Errorf("%s: status %d after %d lookups, want 404 and none", target, resp.Code, f.resolver.lookups)
		}
	}
}

func TestTemplate(t *testing.T) {
	const target = "/api/example.com/v2/domainTemplates/providers/service.example/services/web"

	tests := []struct {
		name  string
		reply *reply // the native answer; nil: unreachable
		want  int
	}{
		{"supported", &reply{200, `{"version": 2}`}, http.StatusOK},
		{"not supported", &reply{404, ""}, http.StatusNotFound},
		{"provider failure", &reply{500, ""}, http.StatusBadGateway},
		{"unreachable", nil, http.StatusBadGateway},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)

			delete(f.provider.replies, nativeTemplate)
			if tt.reply != nil {
				f.provider.replies[nativeTemplate] = *tt.reply
			}

			resp := f.get(t, target)
			if resp.Code != tt.want {
				t.Errorf("status %d, want %d", resp.Code, tt.want)
			}

			if b := resp.Body.String(); tt.want == http.StatusOK && b != "" {
				t.Errorf("body %q, want none", b)
			}

			if last := f.provider.asked[len(f.provider.asked)-1]; last != nativeTemplate {
				t.Errorf("asked %q, want %q", last, nativeTemplate)
			}
		})
	}
}

func TestTemplateErrors(t *testing.T) {
	tests := []struct {
		name   string
		target string
		want   int
	}{
		{"no record", "/api/example.net/v2/domainTemplates/providers/service.example/services/web", http.StatusNotFound},
		{"invalid id", "/api/example.com/v2/domainTemplates/providers/service.example/services/w%20b", http.StatusBadRequest},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if resp := newFixture(t).get(t, tt.target); resp.Code != tt.want {
				t.Errorf("status %d, want %d", resp.Code, tt.want)
			}
		})
	}
}

func TestHealth(t *testing.T) {
	resp := newFixture(t).get(t, "/healthz")
	if resp.Code != http.StatusOK || resp.Body.String() != "ok\n" {
		t.Errorf("status %d", resp.Code)
	}
}

func TestMethod(t *testing.T) {
	f := newFixture(t)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v2/example.com/settings", http.NoBody)
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST status %d, want 405", rec.Code)
	}
}

// TestBounded checks that every request the service makes has a deadline,
// and that failures are logged without the domain.
func TestBounded(t *testing.T) {
	for _, target := range []string{
		"/v2/example.net/settings",
		"/api/example.net/v2/domainTemplates/providers/service.example/services/web",
		applyPath + "?domain=example.net",
	} {
		f := newFixture(t)
		f.get(t, target)

		if f.resolver.lookups != 1 || f.resolver.unbounded != 0 {
			t.Errorf("%s: %d lookups, %d without a deadline", target, f.resolver.lookups, f.resolver.unbounded)
		}

		if log := f.log.String(); strings.Contains(log, "example.net") || !strings.Contains(log, `"error":"no record"`) {
			t.Errorf("%s: log %s", target, log)
		}
	}
}

// TestSettingsSeveralRecords checks that 404 means every end-point said so.
func TestSettingsSeveralRecords(t *testing.T) {
	tests := []struct {
		name   string
		second reply
		want   int
	}{
		{"404 and 404", reply{404, ""}, http.StatusNotFound},
		{"404 and 500", reply{500, ""}, http.StatusBadGateway},
		{"404 and invalid settings", reply{200, "{}"}, http.StatusBadGateway},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			f.resolver.records["_domainconnect.example.com."] = []string{"dc.example.net", "other.example.net"}
			f.provider.replies[nativeSettings] = reply{404, ""}
			f.provider.replies["https://other.example.net/v2/example.com/settings"] = tt.second

			if resp := f.get(t, "/v2/example.com/settings"); resp.Code != tt.want {
				t.Errorf("status %d, want %d", resp.Code, tt.want)
			}
		})
	}
}

// TestLogLines checks that every request gets one log line with its route
// and status, without the path or query.
func TestLogLines(t *testing.T) {
	tests := []struct {
		name   string
		target string
		header []string
		want   []string
	}{
		{
			name: "invalid link", target: applyPath + "?host=www",
			want: []string{`"route":"GET /sync/v2/domainTemplates/providers/{providerId}/services/{serviceId}/apply"`,
				`"status":400`, `"outcome":"invalid link"`, `"providerId":"service.example"`},
		},
		{
			name: "loop", target: "/v2/example.com/settings", header: []string{"User-Agent", connect.UserAgent},
			want: []string{`"route":"GET /v2/{domain}/settings"`, `"status":404`, `"outcome":"loop"`},
		},
		{
			name: "settings", target: "/v2/example.com/settings",
			want: []string{`"status":200`, `"dnsProvider":"dns.example.net"`},
		},
		{
			name: "template", target: "/api/example.com/v2/domainTemplates/providers/service.example/services/web",
			want: []string{`"status":200`, `"dnsProvider":"dns.example.net"`, `"supported":true`, `"serviceId":"web"`},
		},
		{
			name: "unknown route", target: "/example.com/other",
			want: []string{`"route":""`, `"status":404`},
		},
		{name: "health check", target: "/healthz"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			f.get(t, tt.target, tt.header...)

			log := f.log.String()
			if lines := strings.Count(log, "\n"); lines != min(len(tt.want), 1) {
				t.Fatalf("%d log lines, want %d:\n%s", lines, min(len(tt.want), 1), log)
			}

			for _, w := range tt.want {
				if !strings.Contains(log, w) {
					t.Errorf("log lacks %s:\n%s", w, log)
				}
			}

			if strings.Contains(log, "example.com") || strings.Contains(log, "host=") {
				t.Errorf("log holds the path or query:\n%s", log)
			}
		})
	}
}
