package connect

import (
	"context"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"go.seamlessconnect.org/seamless/internal/grammar"
)

// apply hands an apply request (draft-05 Section 8.3.1) off to the domain's
// own provider: it redirects the user agent to the provider's apply URL for
// the same template, with the query string exactly as received. The
// signature covers those bytes, so the provider verifies it as if the
// Service Provider had linked to it directly.
//
// When the provider says it does not support the template, the user gets a
// page that says so instead. When that question fails, the user is sent on
// and the provider answers it.
func (s *server) apply(w http.ResponseWriter, r *http.Request) {
	providerID, serviceID := r.PathValue("providerId"), r.PathValue("serviceId")
	note(r, slog.String("providerId", providerID), slog.String("serviceId", serviceID))

	if !grammar.ID(providerID) || !grammar.ID(serviceID) {
		page(w, r, http.StatusBadRequest, "invalid link", "This link is not a valid Domain Connect link.")
		return
	}

	domain, ok := queryDomain(r.URL.RawQuery)
	if !ok {
		page(w, r, http.StatusBadRequest, "invalid link", "This link is not a valid Domain Connect link: it needs one domain.")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()

	p, err := s.discovery.Discover(ctx, domain)
	if err != nil {
		note(r, slog.String("error", errorKind(err)))
		page(w, r, status(err), "no provider", "We could not find a DNS provider with Domain Connect for this domain.")

		return
	}

	note(r, slog.String("dnsProvider", p.ProviderID))

	if p.URLSyncUX == "" {
		page(w, r, http.StatusNotFound, "no synchronous flow",
			p.DisplayName()+" does not offer Domain Connect links for this domain.")

		return
	}

	if ok, err := s.discovery.Supported(ctx, p, providerID, serviceID); err == nil && !ok {
		page(w, r, http.StatusNotFound, "template not supported",
			p.DisplayName()+" does not support this service's Domain Connect template.")

		return
	}

	// A dc-id needs no escaping in a path.
	location := p.URLSyncUX + "/v2/domainTemplates/providers/" + providerID + "/services/" + serviceID + "/apply"
	if r.URL.RawQuery != "" {
		location += "?" + r.URL.RawQuery
	}

	note(r, slog.String("outcome", "handed off"))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", location)
	w.WriteHeader(http.StatusFound)
}

// queryDomain returns the value of the one domain parameter of a raw query
// string. It reads the query as a provider does: pairs separated by "&",
// names and values form-decoded. The other parameters are not parsed: they
// go to the provider as received.
func queryDomain(raw string) (string, bool) {
	var domain string

	n := 0
	for pair := range strings.SplitSeq(raw, "&") {
		name, value, _ := strings.Cut(pair, "=")
		if name, err := url.QueryUnescape(name); err != nil || name != "domain" {
			continue
		}

		v, err := url.QueryUnescape(value)
		if err != nil {
			return "", false
		}

		domain = v
		n++
	}

	return domain, n == 1
}

var pageTemplate = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Seamless Connect</title>
<p>{{.}}</p>
<p>Return to the service you came from to try again or to set up your DNS by hand.</p>
</html>
`))

// page answers a user agent with a short page and a status, and notes the
// outcome for the log.
func page(w http.ResponseWriter, r *http.Request, status int, outcome, message string) {
	note(r, slog.String("outcome", outcome))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = pageTemplate.Execute(w, message)
}
