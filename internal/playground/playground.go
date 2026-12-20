// Package playground is the Seamless Connect playground: web pages for
// trying Domain Connect against real domains. For now it has one, the domain
// checker:
//
//   - GET /?domain={domain} shows what discovery finds for the domain
//     (draft-05 Section 7): its _domainconnect record, its DNS provider's
//     settings and the flows the provider offers, and how Seamless would
//     connect it.
//
// The server renders the pages, so they need no script. They set no cookies.
// The only other host they load from is Bunny Fonts, for the fonts, which
// gets no referrer.
package playground

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"path"
	"time"

	"go.seamlessconnect.org/seamless/dc/discovery"
)

// ErrConfig is returned by New for a configuration that is not valid.
var ErrConfig = errors.New("playground: invalid configuration")

// Config configures the playground.
type Config struct {
	// Discovery finds a domain's DNS provider. Its Resolver also looks up
	// the _domainconnect record to show it.
	Discovery *discovery.Client
	// NameServers looks up a domain's name servers, to compare them with
	// the ones its DNS provider lists. nil skips the comparison.
	NameServers NSResolver
	// Logger logs one line per request, without the domain. nil discards
	// the lines.
	Logger *slog.Logger
}

//go:embed templates/*.html
var templateFiles embed.FS

//go:embed assets
var assetFiles embed.FS

// csp allows the page its own stylesheet and images, and the fonts of Bunny
// Fonts, and nothing else: no script, no other host, no framing.
const csp = "default-src 'none'; style-src 'self' https://fonts.bunny.net; img-src 'self'; " +
	"font-src 'self' https://fonts.bunny.net; " +
	"form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

type server struct {
	discovery *discovery.Client
	ns        NSResolver
	log       *slog.Logger
	pages     *template.Template
	assets    map[string]asset
}

// New returns the playground's HTTP handler.
func New(cfg Config) (http.Handler, error) {
	if cfg.Discovery == nil || cfg.Discovery.Resolver == nil {
		return nil, fmt.Errorf("%w: no Discovery client with a Resolver", ErrConfig)
	}

	assets, err := loadAssets()
	if err != nil {
		return nil, err
	}

	pages, err := template.New("").Funcs(template.FuncMap{
		"asset": func(name string) string { return "/assets/" + name + "?v=" + assets[name].version },
	}).ParseFS(templateFiles, "templates/*.html")
	if err != nil {
		return nil, fmt.Errorf("playground: templates: %w", err)
	}

	s := &server{
		discovery: cfg.Discovery,
		ns:        cfg.NameServers,
		log:       cfg.Logger,
		pages:     pages,
		assets:    assets,
	}

	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.checker)
	mux.HandleFunc("GET /assets/{name}", s.asset)
	mux.HandleFunc("/", s.notFound)

	return s.logRequests(headers(mux)), nil
}

// headers sets the security headers of every response.
func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")

		next.ServeHTTP(w, r)
	})
}

// render writes the page named name with status.
func (s *server) render(w http.ResponseWriter, r *http.Request, status int, name string, data any) {
	var buf bytes.Buffer
	if err := s.pages.ExecuteTemplate(&buf, name, data); err != nil {
		s.log.LogAttrs(r.Context(), slog.LevelError, "render failed", slog.String("page", name), slog.String("error", err.Error()))
		http.Error(w, "playground: the page could not be rendered", http.StatusInternalServerError)

		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (s *server) notFound(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusNotFound, "notfound.html", page{Title: "Not found"})
}

// page is what every page template gets.
type page struct {
	Title string
	// NoIndex asks search engines not to index the page.
	NoIndex bool
	// Check is the checker's form and result.
	Check *check
}

// asset is a file served under /assets/.
type asset struct {
	body    []byte
	ctype   string
	version string // a hash of body, for the URL and the ETag
}

// contentTypes are the types of the assets, by extension. The playground
// does not use the system's MIME table, because the seamlessd image has none.
var contentTypes = map[string]string{
	".css":   "text/css; charset=utf-8",
	".svg":   "image/svg+xml",
	".woff2": "font/woff2",
}

// loadAssets reads the embedded assets.
func loadAssets() (map[string]asset, error) {
	assets := map[string]asset{}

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
		assets[path.Base(name)] = asset{
			body:    body,
			ctype:   contentTypes[path.Ext(name)],
			version: hex.EncodeToString(sum[:6]),
		}

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("playground: assets: %w", err)
	}

	return assets, nil
}

func (s *server) asset(w http.ResponseWriter, r *http.Request) {
	a, ok := s.assets[r.PathValue("name")]
	if !ok {
		s.notFound(w, r)

		return
	}

	h := w.Header()
	h.Set("Content-Type", a.ctype)
	h.Set("Cache-Control", "public, max-age=86400")
	h.Set("ETag", `"`+a.version+`"`)

	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(a.body))
}
