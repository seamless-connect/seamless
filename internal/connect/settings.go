package connect

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
)

// settings answers the settings end-point (draft-05 Section 7.2) with the
// settings of the domain's own provider. Its urlSyncUX and urlAPI point
// here, so applies and template queries come through this service; every
// other property, vendor properties included, is passed on as received.
func (s *server) settings(w http.ResponseWriter, r *http.Request) {
	if fromSeamless(r) {
		note(r, slog.String("outcome", "loop"))
		http.NotFound(w, r)

		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()

	p, err := s.discovery.Discover(ctx, r.PathValue("domain"))
	if err != nil {
		note(r, slog.String("error", errorKind(err)))
		http.Error(w, http.StatusText(status(err)), status(err))

		return
	}

	note(r, slog.String("dnsProvider", p.ProviderID))

	out := make(map[string]any, len(p.Extensions)+7)
	for name, raw := range p.Extensions {
		out[name] = raw
	}

	out["providerId"] = p.ProviderID
	out["providerName"] = p.ProviderName
	out["urlAPI"] = s.base + "/api/" + p.Domain

	if p.ProviderDisplayName != "" {
		out["providerDisplayName"] = p.ProviderDisplayName
	}

	if p.URLSyncUX != "" {
		out["urlSyncUX"] = s.base + "/sync"
	}

	if p.NameServers != nil {
		out["nameServers"] = p.NameServers
	}

	if p.Crit != nil {
		out["crit"] = p.Crit
	}

	body, err := json.Marshal(out)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}
