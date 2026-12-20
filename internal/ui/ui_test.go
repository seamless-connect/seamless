package ui_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"go.seamlessconnect.org/seamless/internal/ui"
)

func TestCSP(t *testing.T) {
	const want = "default-src 'none'; style-src 'self' https://fonts.bunny.net; img-src 'self'; " +
		"font-src 'self' https://fonts.bunny.net; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

	if got := ui.CSP(); got != want {
		t.Errorf("CSP() = %q", got)
	}

	if got := ui.CSP("https://a.example", "https://b.example"); !strings.Contains(got, "; form-action 'self' https://a.example https://b.example; ") {
		t.Errorf("CSP with forms = %q", got)
	}
}

var pages = fstest.MapFS{
	"p/site.html": {Data: []byte(`{{define "site-name"}}Site{{end}}{{define "site-tag"}}tag{{end}}{{define "site-home"}}/home{{end}}{{define "nav"}}<nav>{{.Title}}</nav>{{end}}`)},
	"p/page.html": {Data: []byte(`{{template "top" .}}<p>{{.Title}}</p>{{template "bottom" .}}`)},
	"p/bad.html":  {Data: []byte(`{{template "top" .}}{{.Missing}}`)},
}

func TestRender(t *testing.T) {
	a, err := ui.LoadAssets()
	if err != nil {
		t.Fatal(err)
	}

	tmpl, err := a.Parse(pages, "p/*.html")
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	if err := ui.Render(rec, tmpl, http.StatusTeapot, "page.html", struct {
		Title   string
		NoIndex bool
	}{"Hello <b>", true}); err != nil {
		t.Fatal(err)
	}

	body := rec.Body.String()
	for _, want := range []string{
		"<title>Hello &lt;b&gt; · Site</title>",
		`<meta name="robots" content="noindex">`,
		`<a class="brand" href="/home">`,
		`<span class="tag">tag</span>`,
		"<nav>Hello &lt;b&gt;</nav>",
		`href="` + a.URL("seamless.css") + `"`,
		"</html>",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %s:\n%s", want, body)
		}
	}

	if rec.Code != http.StatusTeapot || rec.Header().Get("Content-Type") != "text/html; charset=utf-8" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("%d %v", rec.Code, rec.Header())
	}

	rec = httptest.NewRecorder()
	if err := ui.Render(rec, tmpl, http.StatusOK, "bad.html", struct{ Title string }{"x"}); err == nil || rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "<html") {
		t.Errorf("a failed render: %v, %d %q", err, rec.Code, rec.Body)
	}

	if _, err := a.Parse(pages, "p/none*.html"); err == nil {
		t.Error("Parse accepted a pattern without files")
	}
}

func TestAssets(t *testing.T) {
	a, err := ui.LoadAssets()
	if err != nil {
		t.Fatal(err)
	}

	for name, ctype := range map[string]string{"seamless.css": "text/css; charset=utf-8", "mark.svg": "image/svg+xml"} {
		u := a.URL(name)
		if !strings.HasPrefix(u, "/assets/"+name+"?v=") || len(u) != len("/assets/"+name+"?v=")+12 {
			t.Errorf("URL(%s) = %q", name, u)
		}

		rec := httptest.NewRecorder()
		if !a.Serve(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, u, http.NoBody), name) {
			t.Errorf("%s not served", name)
		}

		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != ctype || rec.Header().Get("ETag") != `"`+u[len(u)-12:]+`"` ||
			rec.Header().Get("Cache-Control") != "public, max-age=86400" || rec.Body.Len() == 0 {
			t.Errorf("%s: %d %v", name, rec.Code, rec.Header())
		}
	}

	rec := httptest.NewRecorder()
	if a.Serve(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/assets/nope.css", http.NoBody), "nope.css") || rec.Body.Len() != 0 {
		t.Error("Serve answered for an asset it does not have")
	}
}

func TestHeaders(t *testing.T) {
	rec := httptest.NewRecorder()
	// The handler sets no headers of its own (http.NotFound sets nosniff).
	teapot := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	ui.Headers("csp", teapot).ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody))

	for name, want := range map[string]string{
		"Content-Security-Policy":    "csp",
		"X-Content-Type-Options":     "nosniff",
		"Referrer-Policy":            "no-referrer",
		"Cross-Origin-Opener-Policy": "same-origin",
	} {
		if got := rec.Header().Get(name); got != want {
			t.Errorf("%s = %q", name, got)
		}
	}

	if rec.Code != http.StatusTeapot {
		t.Errorf("status %d", rec.Code)
	}
}
