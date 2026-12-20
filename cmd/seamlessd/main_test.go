package main

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.seamlessconnect.org/seamless/internal/connect"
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

	h, err := newHandler(slog.New(slog.NewJSONHandler(&buf, nil)), "https://Connect.example.org/", "https://Playground.example.org/")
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

	h, err := newHandler(slog.New(slog.NewJSONHandler(&buf, nil)), "https://connect.example.org", "")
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
