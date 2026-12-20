// Package ui is what the web pages of Seamless Connect share: the design
// system's stylesheet and mark, the page layout (layout.html) and the
// security headers. The playground and the Domain Connect endpoint use it.
//
// The pages are rendered on the server and need no script. The only other
// host they load from is Bunny Fonts, for the fonts, which gets no referrer.
package ui

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"
)

//go:embed assets
var assetFiles embed.FS

//go:embed layout.html
var layoutFile string

// CSP returns the Content-Security-Policy of a page: its own stylesheet
// and images and the fonts of Bunny Fonts, and nothing else. No script, no
// other host, no framing. Forms go to the page's own host and to the
// origins in forms, such as "https://connect.example.org".
func CSP(forms ...string) string {
	formAction := strings.Join(append([]string{"'self'"}, forms...), " ")

	return "default-src 'none'; style-src 'self' https://fonts.bunny.net; img-src 'self'; " +
		"font-src 'self' https://fonts.bunny.net; " +
		"form-action " + formAction + "; base-uri 'none'; frame-ancestors 'none'"
}

// Assets are the files a site serves under /assets/.
type Assets struct {
	files map[string]asset
}

// asset is a file served under /assets/.
type asset struct {
	body    []byte
	ctype   string
	version string // a hash of body, for the URL and the ETag
}

// contentTypes are the types of the assets, by extension. The package does
// not use the system's MIME table, because the seamlessd image has none.
var contentTypes = map[string]string{
	".css":   "text/css; charset=utf-8",
	".svg":   "image/svg+xml",
	".woff2": "font/woff2",
}

// LoadAssets reads the embedded assets.
func LoadAssets() (*Assets, error) {
	files := map[string]asset{}

	err := fs.WalkDir(assetFiles, "assets", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}

		if contentTypes[path.Ext(name)] == "" {
			return fmt.Errorf("%s has no known content type", name)
		}

		body, err := assetFiles.ReadFile(name)
		if err != nil {
			return err
		}

		sum := sha256.Sum256(body)
		files[path.Base(name)] = asset{
			body:    body,
			ctype:   contentTypes[path.Ext(name)],
			version: hex.EncodeToString(sum[:6]),
		}

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("ui: assets: %w", err)
	}

	return &Assets{files: files}, nil
}

// URL returns the path of the asset name, with its version, so that a
// changed file gets a new URL.
func (a *Assets) URL(name string) string {
	return "/assets/" + name + "?v=" + a.files[name].version
}

// Serve answers r with the asset name and reports whether there is one.
// Without one it writes nothing, so the caller can answer.
func (a *Assets) Serve(w http.ResponseWriter, r *http.Request, name string) bool {
	f, ok := a.files[name]
	if !ok {
		return false
	}

	h := w.Header()
	h.Set("Content-Type", f.ctype)
	h.Set("Cache-Control", "public, max-age=86400")
	h.Set("ETag", `"`+f.version+`"`)

	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(f.body))

	return true
}

// Parse parses the layout and the page templates in pages that match the
// patterns. The templates can call asset, which returns [Assets.URL].
func (a *Assets) Parse(pages fs.FS, patterns ...string) (*template.Template, error) {
	t, err := template.New("layout").Funcs(template.FuncMap{"asset": a.URL}).Parse(layoutFile)
	if err != nil {
		return nil, fmt.Errorf("ui: layout: %w", err)
	}

	if t, err = t.ParseFS(pages, patterns...); err != nil {
		return nil, fmt.Errorf("ui: pages: %w", err)
	}

	return t, nil
}

// Render writes the page named name of pages with status. When it fails,
// it answers 500 and returns the error, for the caller to log.
func Render(w http.ResponseWriter, pages *template.Template, status int, name string, data any) error {
	var buf bytes.Buffer
	if err := pages.ExecuteTemplate(&buf, name, data); err != nil {
		http.Error(w, "the page could not be rendered", http.StatusInternalServerError)

		return fmt.Errorf("ui: render %s: %w", name, err)
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())

	return nil
}

// Headers sets the security headers of every response: csp as the
// Content-Security-Policy (see [CSP]), no MIME sniffing,
// no referrer, and a browsing context of its own.
func Headers(csp string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")

		next.ServeHTTP(w, r)
	})
}
