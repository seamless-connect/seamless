// Package connect is the hosted Domain Connect endpoint. A Service Provider
// uses it as the DNS provider of any domain.
//
// For a domain with a Domain Connect provider of its own (draft-05 Section
// 7), it is a transparent hand-off proxy that sends the Service Provider
// there:
//
//   - GET /v2/{domain}/settings answers with the provider's settings, with
//     urlSyncUX pointing here.
//   - GET /sync/v2/domainTemplates/providers/{providerId}/services/{serviceId}/apply
//     redirects the user agent to the provider's apply URL with the query
//     string exactly as received, so the provider verifies the signature
//     itself (Section 8.3).
//
// For a domain without one, at a DNS provider Seamless has a [Driver] for,
// the service is the Domain Connect provider itself, as seamlessconnect.org
// (see own.go). For now it stops at a preview of the changes: it reads the
// zone and changes nothing.
//
// The service keeps no state: every request discovers the provider anew,
// and a sign-in at a DNS provider keeps its state in a sealed cookie.
package connect

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"go.seamlessconnect.org/seamless/dc/discovery"
	"go.seamlessconnect.org/seamless/dc/dnszone"
	"go.seamlessconnect.org/seamless/dc/signature"
	dctemplate "go.seamlessconnect.org/seamless/dc/template"
	"go.seamlessconnect.org/seamless/internal/seal"
	"go.seamlessconnect.org/seamless/internal/ui"
	"go.seamlessconnect.org/seamless/provider"
)

// UserAgent is sent with every request the service makes. A request that
// carries it was made by a Seamless Connect service: the domain's
// _domainconnect record points at Seamless itself, and there is no other
// provider to hand off to.
const UserAgent = "Seamless-Connect (+https://seamlessconnect.org)"

// requestTimeout bounds the requests the service makes for one request. It
// stays under the 15 seconds a load balancer in front may allow a response,
// so a slow provider gets the service's own answer rather than the load
// balancer's.
const requestTimeout = 12 * time.Second

// ErrConfig is returned by New for a configuration that is not valid.
var ErrConfig = errors.New("connect: invalid configuration")

// Config configures the service.
type Config struct {
	// BaseURL is the public https URL of the service, such as
	// https://connect.seamlessconnect.org, without a query or fragment.
	// For local development it may be http on localhost, 127.0.0.1 or
	// [::1].
	BaseURL string
	// Discovery finds the domain's own provider. Its HTTP client should
	// come from [HTTPClient].
	Discovery *discovery.Client
	// Logger logs one line per request, without the domain or the query
	// string. nil discards the lines.
	Logger *slog.Logger

	// Drivers are the DNS providers where Seamless is the Domain Connect
	// provider itself, for domains without one of their own. Empty leaves
	// those domains out, and the fields below are not used.
	Drivers []Driver
	// NameServers looks up the name servers of a domain, to find its
	// driver.
	NameServers provider.Resolver
	// TestDomains also finds the driver of a test domain by its name (see
	// [provider.Registry.WithTestDomains]), for testing against a
	// provider's sandbox. Never in production.
	TestDomains bool
	// Templates finds the templates Seamless applies itself.
	Templates Templates
	// Sessions seals the state of a sign-in at a DNS provider into a
	// cookie.
	Sessions *seal.Box
	// Resolver looks up the public key of a signed apply request.
	Resolver signature.Resolver
	// Now returns the current time. It defaults to time.Now.
	Now func() time.Time
}

// Driver is how Seamless works with one DNS provider's API.
type Driver interface {
	// Provider describes the DNS provider.
	Provider() provider.Provider
	// RedirectURL is where the provider sends the user back after they
	// sign in: the CallbackURL of BaseURL and the provider's ID.
	RedirectURL() string
	// AuthorizeURL returns the page where the user signs in at the
	// provider and lets Seamless at their account. The provider sends them
	// back to RedirectURL with state and a code, or an error parameter.
	// verifier is a PKCE code verifier (RFC 7636), new for each sign-in
	// and kept from the browser until Zone: a driver whose provider takes
	// PKCE sends its S256 challenge, and others ignore it. zone is the
	// domain the user signs in for: a driver whose provider can limit the
	// access to one domain asks for zone only.
	AuthorizeURL(state, verifier, zone string) (string, error)
	// Zone trades the code that came back with state, and verifier, for
	// access to the user's account, checks that the account holds zone,
	// and returns its records. Errors wrap those of package provider.
	Zone(ctx context.Context, code, state, verifier, zone string) ([]dnszone.Record, error)
}

// CallbackURL returns the URL where the DNS provider with the ID
// providerID sends the user back to the service at baseURL, after they
// sign in: the redirect URL its driver registers at the provider.
func CallbackURL(baseURL, providerID string) string {
	return strings.TrimSuffix(baseURL, "/") + "/oauth/" + providerID + "/callback"
}

// Templates finds templates. A *registry.Client implements it; its errors
// tell an unknown template from a failed lookup.
type Templates interface {
	Template(ctx context.Context, providerID, serviceID string) (*dctemplate.Template, error)
}

//go:embed pages/*.html
var pageFiles embed.FS

type server struct {
	base      string
	secure    bool // base is https
	discovery *discovery.Client
	log       *slog.Logger
	pages     *template.Template
	assets    *ui.Assets
	own       *own // nil without drivers
}

// New returns the service's HTTP handler.
func New(cfg Config) (http.Handler, error) {
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || !webScheme(u) || u.Host == "" || strings.ContainsAny(cfg.BaseURL, "?#") || u.User != nil {
		return nil, fmt.Errorf("%w: BaseURL %q is not an https URL", ErrConfig, cfg.BaseURL)
	}

	if cfg.Discovery == nil {
		return nil, fmt.Errorf("%w: no Discovery client", ErrConfig)
	}

	assets, err := ui.LoadAssets()
	if err != nil {
		return nil, err
	}

	pages, err := assets.Parse(pageFiles, "pages/*.html")
	if err != nil {
		return nil, err
	}

	s := &server{
		base:      strings.TrimSuffix(cfg.BaseURL, "/"),
		secure:    u.Scheme == "https",
		discovery: cfg.Discovery,
		log:       cfg.Logger,
		pages:     pages,
		assets:    assets,
	}

	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}

	if len(cfg.Drivers) > 0 {
		if s.own, err = newOwn(cfg, s.base); err != nil {
			return nil, err
		}
	}

	const template = "/v2/domainTemplates/providers/{providerId}/services/{serviceId}"

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v2/{domain}/settings", s.settings)
	mux.HandleFunc("GET /sync"+template+"/apply", s.apply)
	mux.HandleFunc("GET /assets/{name}", s.asset)

	if s.own != nil {
		mux.HandleFunc("GET "+template, s.supported)
		mux.HandleFunc("GET /oauth/{driver}/callback", s.callback)
	}

	return s.logRequests(ui.Headers(ui.CSP(), mux)), nil
}

// webScheme reports whether u is https, or http on the local machine, for
// development.
func webScheme(u *url.URL) bool {
	if u.Scheme == "http" {
		h := u.Hostname()

		return h == "localhost" || h == "127.0.0.1" || h == "::1"
	}

	return u.Scheme == "https"
}

func (s *server) asset(w http.ResponseWriter, r *http.Request) {
	if !s.assets.Serve(w, r, r.PathValue("name")) {
		http.NotFound(w, r)
	}
}

// HTTPClient returns the client for Config.Discovery: one from
// [discovery.NewHTTPClient] that sends [UserAgent].
func HTTPClient() *http.Client {
	c := discovery.NewHTTPClient()
	c.Transport = userAgent{c.Transport}

	return c
}

type userAgent struct{ next http.RoundTripper }

func (t userAgent) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Header.Set("User-Agent", UserAgent)

	return t.next.RoundTrip(req)
}

// fromSeamless reports whether r was made by a Seamless Connect service.
func fromSeamless(r *http.Request) bool {
	return r.Header.Get("User-Agent") == UserAgent
}

// status returns the HTTP status for an error of Discover or Supported: 404
// when there is no provider to hand off to, 400 for a request that is not
// valid, and 502 when the provider failed. When Discover tried several
// end-points, 404 means that all of them said so.
func status(err error) int {
	var joined interface{ Unwrap() []error }
	if errors.As(err, &joined) {
		for _, e := range joined.Unwrap() {
			if status(e) != http.StatusNotFound {
				return http.StatusBadGateway
			}
		}

		return http.StatusNotFound
	}

	switch {
	case errors.Is(err, discovery.ErrNoRecord), errors.Is(err, discovery.ErrZoneNotFound):
		return http.StatusNotFound
	case errors.Is(err, discovery.ErrInvalidInput):
		return http.StatusBadRequest
	default:
		return http.StatusBadGateway
	}
}
