package connect

import (
	"context"
	"log/slog"
	"net/http"
)

// template answers the Query Supported Template end-point (draft-05
// Section 8.2) for the domain in the path, with the answer of the domain's
// own provider: 200 without a body when it supports the template, 404 when
// it does not.
func (s *server) template(w http.ResponseWriter, r *http.Request) {
	if fromSeamless(r) {
		note(r, slog.String("outcome", "loop"))
		http.NotFound(w, r)

		return
	}

	note(r, slog.String("providerId", r.PathValue("providerId")), slog.String("serviceId", r.PathValue("serviceId")))

	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()

	p, err := s.discovery.Discover(ctx, r.PathValue("domain"))
	if err != nil {
		note(r, slog.String("error", errorKind(err)))
		http.Error(w, http.StatusText(status(err)), status(err))

		return
	}

	ok, err := s.discovery.Supported(ctx, p, r.PathValue("providerId"), r.PathValue("serviceId"))
	note(r, slog.String("dnsProvider", p.ProviderID), slog.Bool("supported", ok), slog.String("error", errorKind(err)))

	switch {
	case err != nil:
		http.Error(w, http.StatusText(status(err)), status(err))
	case !ok:
		http.NotFound(w, r)
	default:
		w.WriteHeader(http.StatusOK)
	}
}
