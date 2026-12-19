package discovery

import (
	"context"
	"fmt"
	"net/http"

	"go.seamlessconnect.org/seamless/internal/grammar"
)

// Supported reports whether the DNS provider of s supports the template of
// providerID and serviceID (draft-05 Section 8.2). The provider answers
// 2xx when it does and 404 when it does not; any other answer is an error.
func (c *Client) Supported(ctx context.Context, s *Settings, providerID, serviceID string) (bool, error) {
	if c.HTTP == nil {
		return false, fmt.Errorf("%w: a Client needs an HTTP client", ErrInvalidInput)
	}

	if !grammar.ID(providerID) || !grammar.ID(serviceID) {
		return false, fmt.Errorf("%w: providerId %q and serviceId %q must be dc-ids", ErrInvalidInput, providerID, serviceID)
	}

	if s == nil || !validURLPrefix(s.URLAPI) {
		return false, fmt.Errorf("%w: the settings have no valid urlAPI", ErrInvalidInput)
	}

	// A dc-id needs no escaping in a path.
	url := s.URLAPI + "/v2/domainTemplates/providers/" + providerID + "/services/" + serviceID

	status, _, err := c.get(ctx, url)
	if err != nil {
		return false, err
	}

	switch {
	case status == http.StatusNotFound:
		return false, nil
	case status < 200 || status > 299:
		return false, fmt.Errorf("%w: %s: status %d", ErrEndpoint, url, status)
	}

	return true, nil
}
