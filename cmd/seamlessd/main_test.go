package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"go.seamlessconnect.org/seamless/internal/connect"
	"go.seamlessconnect.org/seamless/internal/seal"
)

func TestRunConfig(t *testing.T) {
	log := slog.New(slog.DiscardHandler)

	t.Setenv("SEAMLESS_CONNECT_URL", "")

	if err := run(log, nil); !errors.Is(err, errNoService) {
		t.Errorf("run without a service = %v, want errNoService", err)
	}

	if err := run(log, []string{"-connect-url", "http://connect.example.org"}); !errors.Is(err, connect.ErrConfig) {
		t.Errorf("run with an http URL = %v, want ErrConfig", err)
	}

	if err := run(log, []string{"-unknown"}); err == nil {
		t.Error("run accepted an unknown flag")
	}

	t.Setenv("SEAMLESS_CONNECT_URL", "https://connect.example.org")

	for _, bad := range []string{
		"http://playground.example.org",
		"https://",
		"https://playground.example.org/path",
		"https://playground.example.org/?x=1",
		"https://playground.example.org/#x",
		"https://user@playground.example.org",
		"https://CONNECT.example.org",
		"://",
	} {
		if err := run(log, []string{"-playground-url", bad}); !errors.Is(err, errURL) {
			t.Errorf("run with -playground-url %q = %v, want errURL", bad, err)
		}
	}
}

// TestHandler checks that requests reach the service on their host, and
// that health checks answer on any host.
func TestHandler(t *testing.T) {
	var buf bytes.Buffer

	h, err := newHandler(slog.New(slog.NewJSONHandler(&buf, nil)), config{connectURL: "https://Connect.example.org/", playgroundURL: "https://Playground.example.org/"})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name, method, host, target string
		status                     int
		body, log                  string
	}{
		// The loop guard answers without a lookup.
		{"service", "GET", "connect.example.org", "/v2/example.com/settings", 404, "", `"route":"GET /v2/{domain}/settings"`},
		{"service with port", "GET", "connect.example.org:8080", "/v2/example.com/settings", 404, "", `"route":"GET /v2/{domain}/settings"`},
		{"playground", "GET", "playground.example.org", "/", 200, "", `"service":"playground"`},
		{"playground with port", "GET", "playground.example.org:8080", "/assets/nope", 404, "", `"route":"GET /assets/{name}"`},
		{"health on playground", "GET", "playground.example.org", "/healthz", 200, "ok\n", ""},
		{"unknown host", "GET", "other.example.org", "/v2/example.com/settings", 404, "", `"host":"other.example.org"`},
		{"health on service", "GET", "connect.example.org", "/healthz", 200, "ok\n", ""},
		{"health on address", "GET", "192.0.2.1:8080", "/healthz", 200, "ok\n", ""},
		{"health head", "HEAD", "192.0.2.1", "/healthz", 200, "", ""},
		{"health post", "POST", "connect.example.org", "/healthz", 404, "", `"route":""`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf.Reset()

			req := httptest.NewRequestWithContext(t.Context(), tt.method, tt.target, http.NoBody)
			req.Host = tt.host
			req.Header.Set("User-Agent", connect.UserAgent)

			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != tt.status || (tt.body != "" && rec.Body.String() != tt.body) {
				t.Errorf("status %d, body %q", rec.Code, rec.Body)
			}

			if log := buf.String(); (tt.log == "") != (log == "") || !strings.Contains(log, tt.log) {
				t.Errorf("log %q, want %s", log, tt.log)
			}
		})
	}
}

// TestHandlerWithoutPlayground checks that the playground is optional.
func TestHandlerWithoutPlayground(t *testing.T) {
	var buf bytes.Buffer

	h, err := newHandler(slog.New(slog.NewJSONHandler(&buf, nil)), config{connectURL: "https://connect.example.org"})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody)
	req.Host = "playground.example.org"

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound || !strings.Contains(buf.String(), "request for an unknown host") {
		t.Errorf("status %d, log %q", rec.Code, buf.String())
	}
}

func TestEnvOr(t *testing.T) {
	t.Setenv("SEAMLESS_TEST", "")

	if got := envOr("SEAMLESS_TEST", ":8080"); got != ":8080" {
		t.Errorf("envOr unset = %q", got)
	}

	t.Setenv("SEAMLESS_TEST", ":9000")

	if got := envOr("SEAMLESS_TEST", ":8080"); got != ":9000" {
		t.Errorf("envOr set = %q", got)
	}
}

// sessionKey is a session key for the tests, generated for each run.
var sessionKey = newSessionKey()

func newSessionKey() string {
	key := make([]byte, seal.KeySize)
	_, _ = rand.Read(key) // never fails

	return base64.StdEncoding.EncodeToString(key)
}

func TestEnvConfig(t *testing.T) {
	t.Setenv("SEAMLESS_TEST_DOMAINS", "true")
	t.Setenv("SEAMLESS_SESSION_KEYS", sessionKey)
	t.Setenv("SEAMLESS_DNSIMPLE_CLIENT_ID", "id")
	t.Setenv("SEAMLESS_DNSIMPLE_CLIENT_SECRET", "secret")
	t.Setenv("SEAMLESS_DNSIMPLE_SANDBOX", "true")
	t.Setenv("SEAMLESS_DOMAINCHIEF_CLIENT_ID", "dc-id")
	t.Setenv("SEAMLESS_DOMAINCHIEF_CLIENT_SECRET", "dc-secret")

	want := config{
		testDomains: true, sessionKeys: sessionKey,
		dnsimpleClientID: "id", dnsimpleClientSecret: "secret", dnsimpleSandbox: true,
		domainchiefClientID: "dc-id", domainchiefClientSecret: "dc-secret",
	}
	if got := envConfig(); got != want {
		t.Errorf("envConfig() = %+v", got)
	}

	t.Setenv("SEAMLESS_TEST_DOMAINS", "1")
	t.Setenv("SEAMLESS_DNSIMPLE_SANDBOX", "yes")

	if got := envConfig(); got.testDomains || got.dnsimpleSandbox {
		t.Errorf("only \"true\" turns a switch on: %+v", got)
	}
}

func TestDriverConfig(t *testing.T) {
	ok := config{
		connectURL: "https://connect.example.org", sessionKeys: sessionKey,
		dnsimpleClientID: "id", dnsimpleClientSecret: "secret",
		domainchiefClientID: "dc-id", domainchiefClientSecret: "dc-secret",
	}

	for name, change := range map[string]func(c *config){
		"secret without id":              func(c *config) { c.dnsimpleClientID = "" },
		"id without secret":              func(c *config) { c.dnsimpleClientSecret = "" },
		"Domain Chief secret without id": func(c *config) { c.domainchiefClientID = "" },
		"Domain Chief id without secret": func(c *config) { c.domainchiefClientSecret = "" },
		"no session keys":                func(c *config) { c.sessionKeys = "" },
		"bad session key":                func(c *config) { c.sessionKeys = "c2hvcnQ=" },
		"Domain Chief, no session keys":  func(c *config) { c.dnsimpleClientID, c.dnsimpleClientSecret, c.sessionKeys = "", "", "" },
	} {
		c := ok
		change(&c)

		if _, err := newHandler(slog.New(slog.DiscardHandler), c); !errors.Is(err, errDriver) {
			t.Errorf("%s: %v; want errDriver", name, err)
		}
	}

	if _, err := newHandler(slog.New(slog.DiscardHandler), ok); err != nil {
		t.Errorf("a full configuration: %v", err)
	}
}

func TestAddDrivers(t *testing.T) {
	const base = "https://connect.example.org"

	for _, tt := range []struct {
		name string
		cfg  config
		want []string
	}{
		{name: "none", cfg: config{}},
		{name: "DNSimple", cfg: config{dnsimpleClientID: "id", dnsimpleClientSecret: "secret"}, want: []string{base + "/oauth/dnsimple/callback"}},
		{name: "Domain Chief", cfg: config{domainchiefClientID: "id", domainchiefClientSecret: "secret"}, want: []string{base + "/oauth/domainchief/callback"}},
		{
			name: "both",
			cfg:  config{dnsimpleClientID: "id", dnsimpleClientSecret: "secret", domainchiefClientID: "id", domainchiefClientSecret: "secret"},
			want: []string{base + "/oauth/dnsimple/callback", base + "/oauth/domainchief/callback"},
		},
	} {
		for _, testDomains := range []bool{false, true} {
			var cc connect.Config

			cfg := tt.cfg
			cfg.connectURL, cfg.sessionKeys, cfg.testDomains = base, sessionKey, testDomains

			if err := addDrivers(&cc, cfg); err != nil {
				t.Fatal(err)
			}

			var got []string
			for _, d := range cc.Drivers {
				got = append(got, d.RedirectURL())
			}

			if !slices.Equal(got, tt.want) {
				t.Errorf("%s: redirect URLs %v; want %v", tt.name, got, tt.want)
			}

			if tt.want == nil {
				if !reflect.DeepEqual(cc, connect.Config{}) {
					t.Errorf("%s: %+v; want nothing set", tt.name, cc)
				}

				continue
			}

			if cc.TestDomains != testDomains || cc.NameServers == nil || cc.Templates == nil || cc.Sessions == nil || cc.Resolver == nil {
				t.Errorf("%s, testDomains %v: %+v", tt.name, testDomains, cc)
			}
		}
	}
}

// TestHandlerWithDriver checks that a driver adds the sign-in callback and
// the playground's flow page, and that the two can run on localhost.
func TestHandlerWithDriver(t *testing.T) {
	for _, urls := range [][2]string{
		{"https://connect.example.org", "https://playground.example.org"},
		{"http://localhost:8090", "http://127.0.0.1:8090"},
		{"https://connect.example.org/", "https://playground.example.org/"},
	} {
		h, err := newHandler(slog.New(slog.DiscardHandler), config{
			connectURL: urls[0], playgroundURL: urls[1], testDomains: true,
			sessionKeys: sessionKey, dnsimpleClientID: "id", dnsimpleClientSecret: "secret", dnsimpleSandbox: true,
			domainchiefClientID: "dc-id", domainchiefClientSecret: "dc-secret",
		})
		if err != nil {
			t.Fatal(err)
		}

		dc, pg := strings.TrimSuffix(urls[0], "/"), strings.TrimSuffix(urls[1], "/")

		for target, want := range map[string]string{
			dc + "/oauth/dnsimple/callback?code=c&state=s":    "This sign-in has expired",
			dc + "/oauth/domainchief/callback?code=c&state=s": "This sign-in has expired",
			pg + "/flow": `action="` + dc + `/sync/v2/domainTemplates/providers/exampleservice.domainconnect.org/services/template1/apply"`,
		} {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, http.NoBody))

			if !strings.Contains(rec.Body.String(), want) {
				t.Errorf("%s: %d, does not say %s", target, rec.Code, want)
			}
		}

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, pg+"/flow", http.NoBody))

		if !strings.Contains(rec.Body.String(), "sandbox test domain") {
			t.Errorf("%s/flow does not mention test domains", pg)
		}

		if !strings.Contains(rec.Body.String(), "enter a domain at DNSimple or Domain Chief<small>") {
			t.Errorf("%s/flow does not name DNSimple and Domain Chief", pg)
		}
	}

	h, err := newHandler(slog.New(slog.DiscardHandler), config{connectURL: "https://connect.example.org", playgroundURL: "https://playground.example.org"})
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://playground.example.org/flow", http.NoBody))

	if rec.Code != http.StatusNotFound {
		t.Errorf("/flow without a driver: %d; want 404", rec.Code)
	}
}
