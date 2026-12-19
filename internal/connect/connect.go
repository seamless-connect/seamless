// Package connect is the hosted Domain Connect endpoint. For now it is a
// transparent hand-off proxy: a Service Provider uses it as the DNS
// provider of any domain, and it finds the domain's own Domain Connect
// provider (draft-05 Section 7) and sends the Service Provider there.
//
//   - GET /v2/{domain}/settings answers with the provider's settings, with
//     urlSyncUX and urlAPI pointing here.
//   - GET /api/{domain}/v2/domainTemplates/providers/{providerId}/services/{serviceId}
//     asks the provider whether it supports the template (Section 8.2).
//   - GET /sync/v2/domainTemplates/providers/{providerId}/services/{serviceId}/apply
//     redirects the user agent to the provider's apply URL with the query
//     string exactly as received, so the provider verifies the signature
//     itself (Section 8.3).
//
// The service keeps no state: every request discovers the provider anew.
package connect

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"go.seamlessconnect.org/seamless/dc/discovery"
)

// UserAgent is sent with every request the service makes. A request that
// carries it was made by a Seamless Connect service: the domain's
// _domainconnect record points at Seamless itself, and there is no other
// provider to hand off to.
const UserAgent = "Seamless-Connect (+https://seamlessconnect.org)"

// requestTimeout bounds the requests the service makes for one request.
const requestTimeout = 25 * time.Second

// ErrConfig is returned by New for a configuration that is not valid.
var ErrConfig = errors.New("connect: invalid configuration")

// Config configures the service.
type Config struct {
	// BaseURL is the public https URL of the service, such as
	// https://connect.seamlessconnect.org, without a query or fragment.
	BaseURL string
	// Discovery finds the domain's own provider. Its HTTP client should
	// come from [HTTPClient].
	Discovery *discovery.Client
	// Logger logs one line per request, without the domain or the query
	// string. nil discards the lines.
	Logger *slog.Logger
}

type server struct {
	base      string
	discovery *discovery.Client
	log       *slog.Logger
}

// New returns the service's HTTP handler.
func New(cfg Config) (http.Handler, error) {
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || strings.ContainsAny(cfg.BaseURL, "?#") || u.User != nil {
		return nil, fmt.Errorf("%w: BaseURL %q is not an https URL", ErrConfig, cfg.BaseURL)
	}

	if cfg.Discovery == nil {
		return nil, fmt.Errorf("%w: no Discovery client", ErrConfig)
	}

	s := &server{
		base:      strings.TrimSuffix(cfg.BaseURL, "/"),
		discovery: cfg.Discovery,
		log:       cfg.Logger,
	}

	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}

	const template = "/v2/domainTemplates/providers/{providerId}/services/{serviceId}"

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v2/{domain}/settings", s.settings)
	mux.HandleFunc("GET /api/{domain}"+template, s.template)
	mux.HandleFunc("GET /sync"+template+"/apply", s.apply)
	mux.HandleFunc(healthRoute, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})

	return s.logRequests(mux), nil
}

// healthRoute is the route of the health check.
const healthRoute = "GET /healthz"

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
