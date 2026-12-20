package connect

import (
	"context"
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
//
// A domain without a provider of its own that a driver claims is applied
// by the service itself (see applyOwn).
func (s *server) apply(w http.ResponseWriter, r *http.Request) {
	providerID, serviceID := r.PathValue("providerId"), r.PathValue("serviceId")
	note(r, slog.String("providerId", providerID), slog.String("serviceId", serviceID))

	if !grammar.ID(providerID) || !grammar.ID(serviceID) {
		s.page(w, r, http.StatusBadRequest, about{}, "invalid link", "This link doesn't work", "This is not a valid Domain Connect link.", nextBrokenLink)
		return
	}

	domain, ok := queryDomain(r.URL.RawQuery)
	if !ok {
		s.page(w, r, http.StatusBadRequest, about{}, "invalid link", "This link doesn't work", "This Domain Connect link does not name one domain.", nextBrokenLink)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()

	p, err := s.discovery.Discover(ctx, domain)
	if err != nil {
		if c := s.claim(ctx, r, domain, err); c != nil {
			s.applyOwn(ctx, w, r, c)

			return
		}

		note(r, slog.String("error", errorKind(err)))
		s.page(w, r, status(err), about{Domain: domain}, "no provider", "No DNS provider found",
			"Seamless Connect could not find a DNS provider for this domain that it can connect to.", nextByHand)

		return
	}

	note(r, slog.String("dnsProvider", p.ProviderID))

	if p.URLSyncUX == "" {
		s.page(w, r, http.StatusNotFound, about{Domain: domain, Provider: p.DisplayName()}, "no synchronous flow", "No Domain Connect links",
			p.DisplayName()+" does not offer Domain Connect links for this domain.", nextByHand)

		return
	}

	if ok, err := s.discovery.Supported(ctx, p, providerID, serviceID); err == nil && !ok {
		s.page(w, r, http.StatusNotFound, about{Domain: domain, Provider: p.DisplayName()}, "template not supported", "Service not supported",
			p.DisplayName()+" does not support this service's Domain Connect template.", nextByHand)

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
