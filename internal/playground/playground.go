// Package playground is the Seamless Connect playground: web pages for
// trying Domain Connect against real domains.
//
//   - GET /?domain={domain}, the domain checker, shows what discovery finds
//     for the domain (draft-05 Section 7): its _domainconnect record, its
//     DNS provider's settings and the flows the provider offers, and how
//     Seamless would connect it.
//   - GET /flow, when Config.ConnectURL is set, has forms that start the
//     synchronous flow at the Domain Connect endpoint with the example
//     service's templates, to try it end to end.
//
// The pages share the look of internal/ui. They set no cookies.
package playground

import (
	"embed"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"go.seamlessconnect.org/seamless/dc/discovery"
	"go.seamlessconnect.org/seamless/internal/ui"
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
	// ConnectURL is the URL of the Domain Connect endpoint, for the forms
	// of GET /flow. Empty leaves the page out.
	ConnectURL string
	// TestDomains says that the endpoint claims test domains, so the page
	// suggests one.
	TestDomains bool
	// DNSProviders names the DNS providers the endpoint has drivers for,
	// for GET /flow. Required with ConnectURL.
	DNSProviders []string
}

//go:embed templates/*.html
var templateFiles embed.FS

type server struct {
	discovery *discovery.Client
	ns        NSResolver
	log       *slog.Logger
	pages     *template.Template
	assets    *ui.Assets
	connect   string // ConnectURL without a trailing /
	testDoms  bool
	// providers names the DNS providers, as the flow page says them.
	providers string
}

// New returns the playground's HTTP handler.
func New(cfg Config) (http.Handler, error) {
	if cfg.Discovery == nil || cfg.Discovery.Resolver == nil {
		return nil, fmt.Errorf("%w: no Discovery client with a Resolver", ErrConfig)
	}

	assets, err := ui.LoadAssets()
	if err != nil {
		return nil, err
	}

	pages, err := assets.Parse(templateFiles, "templates/*.html")
	if err != nil {
		return nil, err
	}

	s := &server{
		discovery: cfg.Discovery,
		ns:        cfg.NameServers,
		log:       cfg.Logger,
		pages:     pages,
		assets:    assets,
		connect:   strings.TrimSuffix(cfg.ConnectURL, "/"),
		testDoms:  cfg.TestDomains,
		providers: joinNames(cfg.DNSProviders),
	}

	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.checker)

	var forms []string

	if s.connect != "" {
		u, err := url.Parse(s.connect)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return nil, fmt.Errorf("%w: ConnectURL %q is not a URL", ErrConfig, cfg.ConnectURL)
		}

		if s.providers == "" {
			return nil, fmt.Errorf("%w: ConnectURL without DNSProviders", ErrConfig)
		}

		// The forms go to the endpoint, which redirects to the DNS
		// provider's sign-in or, for a domain with a provider of its own,
		// to that provider. Browsers check form-action on every redirect,
		// so the forms may go on to any https origin.
		forms = append(forms, u.Scheme+"://"+u.Host, "https:")

		mux.HandleFunc("GET /flow", s.flow)
	}
	mux.HandleFunc("GET /assets/{name}", s.asset)
	mux.HandleFunc("/", s.notFound)

	return s.logRequests(ui.Headers(ui.CSP(forms...), mux)), nil
}

// render writes the page named name with status.
func (s *server) render(w http.ResponseWriter, r *http.Request, status int, name string, data page) {
	data.FlowOn = s.connect != ""

	if err := ui.Render(w, s.pages, status, name, data); err != nil {
		s.log.LogAttrs(r.Context(), slog.LevelError, "render failed", slog.String("page", name), slog.String("error", err.Error()))
	}
}

func (s *server) notFound(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusNotFound, "notfound.html", page{Title: "Not found"})
}

// page is what every page template gets.
type page struct {
	Title string
	// NoIndex asks search engines not to index the page.
	NoIndex bool
	// Tab is the tab of the page in the navigation.
	Tab string
	// FlowOn says that the playground has the flow page.
	FlowOn bool
	// Check is the checker's form and result.
	Check *check
	// Flow is the flow page's forms.
	Flow *flowPage
}

// flowPage is the data of the flow page.
type flowPage struct {
	// Apply is the apply URL of the example service's templates, without
	// the service ID and /apply.
	Apply string
	// TestDomains says that the endpoint claims test domains.
	TestDomains bool
	// DNSProviders names the DNS providers, such as "DNSimple or
	// DigitalOcean".
	DNSProviders string
}

// The example service whose templates the flow page uses, from the
// Templates repository. Its templates are not signed.
const exampleService = "exampleservice.domainconnect.org"

func (s *server) flow(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "flow.html", page{Title: "Try the flow", Tab: "flow", Flow: &flowPage{
		Apply:        s.connect + "/sync/v2/domainTemplates/providers/" + exampleService + "/services/",
		TestDomains:  s.testDoms,
		DNSProviders: s.providers,
	}})
}

// joinNames joins names as a sentence does: "A", "A or B", "A, B or C".
func joinNames(names []string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}

	return strings.Join(names[:len(names)-1], ", ") + " or " + names[len(names)-1]
}

func (s *server) asset(w http.ResponseWriter, r *http.Request) {
	if !s.assets.Serve(w, r, r.PathValue("name")) {
		s.notFound(w, r)
	}
}
