package playground_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.seamlessconnect.org/seamless/dc/discovery"
	"go.seamlessconnect.org/seamless/internal/playground"
)

// resolver answers TXT lookups from a map; a missing name does not exist,
// and a name mapped to nil fails as a server failure does. It counts the
// lookups made without a deadline.
type resolver struct {
	records   map[string][]string
	unbounded int
}

func (r *resolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if _, ok := ctx.Deadline(); !ok {
		r.unbounded++
	}

	records, ok := r.records[name]
	switch {
	case !ok:
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	case records == nil:
		return nil, &net.DNSError{Err: "server misbehaving", Name: name}
	}

	return records, nil
}

// nameServers answers NS lookups from a map.
type nameServers map[string][]string

func (n nameServers) LookupNS(_ context.Context, name string) ([]*net.NS, error) {
	hosts, ok := n[name]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}

	var ns []*net.NS
	for _, h := range hosts {
		ns = append(ns, &net.NS{Host: h})
	}

	return ns, nil
}

type reply struct {
	status int
	body   string
}

// provider answers requests by URL from a map. A URL that is not in the
// map fails as an unreachable host does.
type provider map[string]reply

func (p provider) Do(req *http.Request) (*http.Response, error) {
	r, ok := p[req.URL.String()]
	if !ok {
		return nil, errors.New("connection refused")
	}

	return &http.Response{StatusCode: r.status, Body: io.NopCloser(strings.NewReader(r.body)), Request: req}, nil
}

const settingsURL = "https://dc.example.net/v2/example.com/settings"

// settingsJSON are the settings of the provider of example.com.
const settingsJSON = `{
	"providerId": "dns.example.net",
	"providerName": "Example DNS",
	"providerDisplayName": "Example DNS Brand",
	"urlSyncUX": "https://connect.example.net/sync",
	"urlAPI": "https://api.example.net/dc",
	"nameServers": ["ns1.example.net", "ns2.example.net", "ns1.example.net"],
	"urlAsyncUX": "https://connect.example.net/async",
	"width": 750,
	"big": 12345678901234567890
}`

// world is the DNS and the providers a test sees.
type world struct {
	records map[string][]string
	ns      nameServers
	replies provider
}

// ready is a world where example.com is ready for Domain Connect.
func ready() world {
	return world{
		records: map[string][]string{"_domainconnect.example.com.": {"dc.example.net"}},
		ns:      nameServers{"example.com.": {"NS2.example.net.", "ns1.example.net.", "ns2.example.net"}},
		replies: provider{settingsURL: {200, settingsJSON}},
	}
}

func newServer(t *testing.T, w world, log *slog.Logger) (http.Handler, *resolver) {
	t.Helper()

	r := &resolver{records: w.records}

	h, err := playground.New(playground.Config{
		Discovery:   &discovery.Client{Resolver: r, HTTP: w.replies},
		NameServers: w.ns,
		Logger:      log,
	})
	if err != nil {
		t.Fatal(err)
	}

	return h, r
}

func get(t *testing.T, h http.Handler, target string) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, http.NoBody)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	return rec
}

func TestNew(t *testing.T) {
	for _, cfg := range []playground.Config{
		{},
		{Discovery: &discovery.Client{}},
	} {
		if _, err := playground.New(cfg); !errors.Is(err, playground.ErrConfig) {
			t.Errorf("New(%+v) = %v, want ErrConfig", cfg, err)
		}
	}
}

func TestChecker(t *testing.T) {
	tests := []struct {
		name   string
		world  func() world
		target string
		status int
		want   []string       // in the page
		not    []string       // not in the page
		count  map[string]int // in the page so many times
	}{
		{
			name:   "form",
			world:  ready,
			target: "/",
			status: 200,
			want:   []string{"Check a domain", `name="domain"`, " autofocus", "what the checker looks at", "Next in the playground."},
			not:    []string{`class="result"`, "noindex"},
		},
		{
			name:   "blank",
			world:  ready,
			target: "/?domain=+",
			status: 200,
			not:    []string{`class="result"`},
		},
		{
			name:   "ready",
			world:  ready,
			target: "/?domain=example.com",
			status: 200,
			want: []string{
				"Ready for Domain Connect.",
				"Example DNS Brand runs Domain Connect for example.com",
				"dc.example.net <span class=\"used\">· used</span>",
				"✓ found", "✓ valid", "✓ offered", "✓ match the provider", "✓ available",
				"https://dc.example.net/v2/example.com/settings",
				"Example DNS Brand · dns.example.net",
				"https://connect.example.net/sync",
				"ns1.example.net, ns2.example.net",
				`<span class="k">&#34;providerId&#34;</span>: <span class="s">&#34;dns.example.net&#34;</span>,`,
				`<span class="k">&#34;width&#34;</span>: <span class="n">750</span>`,
				`<span class="n">12345678901234567890</span>`,
				`<span class="pill">offered</span>`,
				`value="example.com"`,
				`<meta name="robots" content="noindex">`,
				`<span class="p">$</span> curl &#39;https://dc.example.net/v2/example.com/settings&#39;`,
			},
			not: []string{"autofocus", "what the checker looks at"},
		},
		{
			name:   "URL pasted",
			world:  ready,
			target: "/?domain=" + "+https%3A%2F%2FExample.COM.%2Fpath%3Fq+",
			status: 200,
			want:   []string{"Ready for Domain Connect.", "<span class=\"idx\">02</span>example.com"},
		},
		{
			name:   "spaces around",
			world:  ready,
			target: "/?domain=+example.com%09",
			status: 200,
			want:   []string{"Ready for Domain Connect."},
		},
		{
			name: "no synchronous flow",
			world: func() world {
				w := ready()
				w.replies = provider{settingsURL: {200, `{"providerId": "dns.example.net", "providerName": "Example DNS", "urlAPI": "https://api.example.net", "width": 1, "urlAsyncUX": null}`}}

				return w
			},
			target: "/?domain=example.com",
			status: 200,
			want:   []string{"Domain Connect, without the synchronous flow.", "no synchronous flow", `<span class="pill">not listed</span>`},
			not:    []string{"✓ offered", "✓ available"},
			// Neither the synchronous nor the asynchronous flow.
			count: map[string]int{`<span class="pill">not offered</span>`: 2},
		},
		{
			name: "name servers differ",
			world: func() world {
				w := ready()
				w.ns = nameServers{"example.com.": {"ns1.example.org."}}

				return w
			},
			target: "/?domain=example.com",
			status: 200,
			want:   []string{"differ from the provider", "ns1.example.org"},
		},
		{
			name: "no record",
			world: func() world {
				w := ready()
				w.records = nil

				return w
			},
			target: "/?domain=example.com",
			status: 200,
			want:   []string{"No Domain Connect yet.", `<span class="pill bad">missing</span>`, "; no record", `<span class="pill">skipped</span>`, "ns1.example.net, ns2.example.net"},
			not:    []string{"✓ found", "✓ match", "differ"},
		},
		{
			name: "invalid record",
			world: func() world {
				w := ready()
				w.records = map[string][]string{"_domainconnect.example.com.": {"https://dc.example.net"}}

				return w
			},
			target: "/?domain=example.com",
			status: 200,
			want:   []string{"No Domain Connect yet.", "not valid", "<small>https://dc.example.net</small>"},
		},
		{
			name: "invalid record skipped",
			world: func() world {
				w := ready()
				w.records = map[string][]string{"_domainconnect.example.com.": {"https://dc.example.net", "dc.example.net"}}

				return w
			},
			target: "/?domain=example.com",
			status: 200,
			want:   []string{"Ready for Domain Connect.", "<small>https://dc.example.net</small>", `<small>dc.example.net <span class="used">`},
			count:  map[string]int{`class="used"`: 1},
		},
		{
			name: "record used after the ones shown",
			world: func() world {
				w := ready()
				w.records = map[string][]string{"_domainconnect.example.com.": {"a", "b", "c", "d", "e", "f", "dc.example.net", "dc.example.net"}}

				return w
			},
			target: "/?domain=example.com",
			status: 200,
			want:   []string{"<small>e</small>", `<small>dc.example.net <span class="used">`},
			not:    []string{"<small>f</small>"},
			count:  map[string]int{"<small>dc.example.net": 1},
		},
		{
			name: "quote in the record",
			world: func() world {
				w := ready()
				w.records = map[string][]string{"_domainconnect.example.com.": {"dc.example.net/a'b;c"}}
				w.replies = provider{"https://dc.example.net/a'b;c/v2/example.com/settings": {200, settingsJSON}}

				return w
			},
			target: "/?domain=example.com",
			status: 200,
			// The command quotes the URL for the shell: 'https://dc.example.net/a'\''b;c/...'
			want: []string{`curl &#39;https://dc.example.net/a&#39;\&#39;&#39;b;c/v2/example.com/settings&#39;`},
		},
		{
			name: "zone not found",
			world: func() world {
				w := ready()
				w.replies = provider{settingsURL: {404, ""}}

				return w
			},
			target: "/?domain=example.com",
			status: 200,
			want:   []string{"The record points elsewhere.", "zone not found", "✓ found", "it does not hold the zone"},
		},
		{
			name: "provider fails",
			world: func() world {
				w := ready()
				w.replies = provider{settingsURL: {500, ""}}

				return w
			},
			target: "/?domain=example.com",
			status: 200,
			want:   []string{"The DNS provider did not answer.", `<span class="pill bad">failed</span>`, "could not be used"},
		},
		{
			name: "one end-point fails, the other does not hold the zone",
			world: func() world {
				w := ready()
				w.records = map[string][]string{"_domainconnect.example.com.": {"dc.example.net", "down.example.net"}}
				w.replies = provider{settingsURL: {404, ""}}

				return w
			},
			target: "/?domain=example.com",
			status: 200,
			want:   []string{"The DNS provider did not answer."},
		},
		{
			name: "critical property",
			world: func() world {
				w := ready()
				w.replies = provider{settingsURL: {200, `{"providerId": "dns.example.net", "providerName": "Example DNS", "urlAPI": "https://api.example.net", "x": 1, "crit": ["x"]}`}}

				return w
			},
			target: "/?domain=example.com",
			status: 200,
			want:   []string{"The settings need a feature Seamless lacks.", "not understood"},
		},
		{
			name: "lookup fails",
			world: func() world {
				w := ready()
				w.records = map[string][]string{"_domainconnect.example.com.": nil}

				return w
			},
			target: "/?domain=example.com",
			status: 200,
			want:   []string{"The DNS lookup failed.", "lookup failed"},
		},
		{
			name:   "invalid domain",
			world:  ready,
			target: "/?domain=not+a+domain",
			status: 400,
			want:   []string{"Enter a domain name", `aria-invalid="true"`, `value="not a domain"`, "noindex"},
			not:    []string{`class="result"`},
		},
		{
			name:   "too long",
			world:  ready,
			target: "/?domain=" + strings.Repeat("a", 290) + ".example.com",
			status: 400,
			want:   []string{"Enter a domain name"},
		},
		{
			name: "markup from the provider is escaped",
			world: func() world {
				w := ready()
				w.replies = provider{settingsURL: {200, `{"providerId": "dns.example.net", "providerName": "<b>x</b>", "urlAPI": "https://api.example.net", "v": "</pre>"}`}}

				return w
			},
			target: "/?domain=example.com",
			status: 200,
			want:   []string{"&lt;b&gt;x&lt;/b&gt;", "&lt;/pre&gt;"},
			not:    []string{"<b>x</b>"},
		},
		{
			name: "long values are cut",
			world: func() world {
				w := ready()
				w.records = map[string][]string{"_domainconnect.example.com.": {strings.Repeat("x", 300), strings.Repeat("y", 200), "b", "c", "d", "e"}}

				return w
			},
			target: "/?domain=example.com",
			status: 200,
			want:   []string{strings.Repeat("x", 200) + "…", "<small>" + strings.Repeat("y", 200) + "</small>", "<small>d</small>"},
			not:    []string{strings.Repeat("x", 201), "<small>e</small>"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, _ := newServer(t, tt.world(), nil)

			rec := get(t, h, tt.target)
			body := rec.Body.String()

			if rec.Code != tt.status {
				t.Errorf("status %d, want %d", rec.Code, tt.status)
			}

			for _, s := range tt.want {
				if !strings.Contains(body, s) {
					t.Errorf("page lacks %q", s)
				}
			}

			for _, s := range tt.not {
				if strings.Contains(body, s) {
					t.Errorf("page has %q", s)
				}
			}

			for s, n := range tt.count {
				if got := strings.Count(body, s); got != n {
					t.Errorf("page has %q %d times, want %d", s, got, n)
				}
			}

			if t.Failed() {
				t.Log(body)
			}
		})
	}
}

// TestCheckBounded checks that the lookups of a check have a deadline.
func TestCheckBounded(t *testing.T) {
	h, r := newServer(t, ready(), nil)

	get(t, h, "/?domain=example.com")

	if r.unbounded != 0 {
		t.Errorf("%d lookups without a deadline", r.unbounded)
	}
}

// TestWithoutNameServers checks that the name server lookup is optional.
func TestWithoutNameServers(t *testing.T) {
	w := ready()
	w.ns = nil

	r := &resolver{records: w.records}

	h, err := playground.New(playground.Config{Discovery: &discovery.Client{Resolver: r, HTTP: w.replies}})
	if err != nil {
		t.Fatal(err)
	}

	body := get(t, h, "/?domain=example.com").Body.String()
	if !strings.Contains(body, "Ready for Domain Connect.") || strings.Contains(body, "match the provider") {
		t.Errorf("page %s", body)
	}
}

func TestHeaders(t *testing.T) {
	h, _ := newServer(t, ready(), nil)

	for _, target := range []string{"/", "/?domain=example.com", "/?domain=x", "/assets/playground.css", "/nope"} {
		rec := get(t, h, target)

		for name, want := range map[string]string{
			"Content-Security-Policy": "default-src 'none'; style-src 'self' https://fonts.bunny.net; img-src 'self'; font-src 'self' https://fonts.bunny.net; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
			"X-Content-Type-Options":  "nosniff",
			"Referrer-Policy":         "no-referrer",
		} {
			if got := rec.Header().Get(name); got != want {
				t.Errorf("%s: %s = %q, want %q", target, name, got, want)
			}
		}

		if rec.Header().Get("Set-Cookie") != "" {
			t.Errorf("%s sets a cookie", target)
		}
	}

	if got := get(t, h, "/").Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("page Cache-Control = %q", got)
	}
}

func TestAssets(t *testing.T) {
	h, _ := newServer(t, ready(), nil)

	page := get(t, h, "/").Body.String()

	for name, ctype := range map[string]string{"playground.css": "text/css; charset=utf-8", "mark.svg": "image/svg+xml"} {
		rec := get(t, h, "/assets/"+name)
		etag := rec.Header().Get("ETag")

		if rec.Code != 200 || rec.Header().Get("Content-Type") != ctype || rec.Body.Len() == 0 {
			t.Errorf("%s: status %d, type %q, %d bytes", name, rec.Code, rec.Header().Get("Content-Type"), rec.Body.Len())
		}

		if rec.Header().Get("Cache-Control") != "public, max-age=86400" {
			t.Errorf("%s: Cache-Control %q", name, rec.Header().Get("Cache-Control"))
		}

		// The page links the asset with its version, which is its ETag.
		if link := "/assets/" + name + "?v=" + strings.Trim(etag, `"`); len(etag) < 3 || !strings.Contains(page, link) {
			t.Errorf("%s: page does not link %s", name, link)
		}

		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/assets/"+name, http.NoBody)
		req.Header.Set("If-None-Match", etag)

		again := httptest.NewRecorder()
		h.ServeHTTP(again, req)

		if again.Code != http.StatusNotModified {
			t.Errorf("%s with If-None-Match: status %d", name, again.Code)
		}
	}

	for _, target := range []string{"/assets/nope.css", "/assets/", "/assets/..%2fplayground.go", "/elsewhere"} {
		rec := get(t, h, target)
		if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "Nothing here") {
			t.Errorf("%s: status %d", target, rec.Code)
		}
	}

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", http.NoBody)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code == http.StatusOK {
		t.Error("POST / answered 200")
	}
}

// TestLog checks the log lines: one per request, with the outcome but not
// the domain.
func TestLog(t *testing.T) {
	var buf bytes.Buffer

	h, _ := newServer(t, ready(), slog.New(slog.NewJSONHandler(&buf, nil)))

	for target, want := range map[string]string{
		"/?domain=example.com": `"route":"GET /{$}","status":200,`,
		"/?domain=nope":        `"status":400,`,
		"/assets/mark.svg":     `"route":"GET /assets/{name}","status":200,`,
		"/x":                   `"route":"/","status":404,`,
	} {
		buf.Reset()
		get(t, h, target)

		line := buf.String()
		if strings.Count(line, "\n") != 1 || !strings.Contains(line, want) || !strings.Contains(line, `"service":"playground"`) {
			t.Errorf("%s: log %q, want %s", target, line, want)
		}

		if strings.Contains(line, "example.com") || strings.Contains(line, "nope") {
			t.Errorf("%s: log holds the domain: %q", target, line)
		}
	}

	buf.Reset()
	get(t, h, "/?domain=example.com")

	if !strings.Contains(buf.String(), `"outcome":"ready"`) {
		t.Errorf("log %q lacks the outcome", buf.String())
	}
}
