package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"

	"go.seamlessconnect.org/seamless/dc/dnszone"
	"go.seamlessconnect.org/seamless/internal/grammar"
)

// Settings are the Domain Connect settings of a domain at its DNS provider
// (draft-05 Section 7.2).
type Settings struct {
	// Domain is the zone apex the settings are for, in lower-case A-label
	// form.
	Domain string
	// Record is the value of the domain's _domainconnect record that the
	// settings were fetched from: the host, and optional path, of the
	// settings end-point.
	Record string
	// ProviderID identifies the DNS provider.
	ProviderID string
	// ProviderName is the name of the DNS provider.
	ProviderName string
	// ProviderDisplayName is the name to display, if the provider gave one.
	// It may differ per domain for a provider with several brands.
	ProviderDisplayName string
	// URLSyncUX is the URL prefix of the synchronous flow, or "" when the
	// provider does not offer it for this domain.
	URLSyncUX string
	// URLAPI is the URL prefix of the provider's REST API.
	URLAPI string
	// NameServers are the name servers of the zone at the provider, if
	// given.
	NameServers []string
	// Crit lists the properties the provider requires a client to
	// understand.
	Crit []string
	// Extensions holds the properties draft-05 does not define, such as
	// vendor properties and the reserved urlAsyncUX, as received.
	Extensions map[string]json.RawMessage
}

// DisplayName returns the name to show for the DNS provider:
// ProviderDisplayName if given, ProviderName otherwise.
func (s *Settings) DisplayName() string {
	if s.ProviderDisplayName != "" {
		return s.ProviderDisplayName
	}

	return s.ProviderName
}

// defined are the settings properties of draft-05; every other property
// goes into Settings.Extensions.
var defined = []string{
	"providerId", "providerName", "providerDisplayName", "urlSyncUX", "urlAPI", "nameServers", "crit",
}

// settings calls the settings end-point named by prefix for the zone name.
func (c *Client) settings(ctx context.Context, prefix, name string) (*Settings, error) {
	url := "https://" + prefix + "/v2/" + name + "/settings"

	status, body, err := c.get(ctx, url)
	if err != nil {
		return nil, err
	}

	switch {
	case status == http.StatusNotFound:
		return nil, fmt.Errorf("%w: %s", ErrZoneNotFound, url)
	case status < 200 || status > 299:
		return nil, fmt.Errorf("%w: %s: status %d", ErrEndpoint, url, status)
	}

	s, err := c.parseSettings(body)
	if err != nil {
		return nil, fmt.Errorf("%w (%s)", err, url)
	}

	s.Domain = name
	s.Record = prefix

	return s, nil
}

// parseSettings parses and checks a settings response.
func (c *Client) parseSettings(body []byte) (*Settings, error) {
	var props map[string]json.RawMessage
	if err := json.Unmarshal(body, &props); err != nil || props == nil {
		return nil, fmt.Errorf("%w: the settings are not a JSON object", ErrEndpoint)
	}

	s := &Settings{}
	fields := []struct {
		name     string
		dst      any
		required bool
	}{
		{"providerId", &s.ProviderID, true},
		{"providerName", &s.ProviderName, true},
		{"providerDisplayName", &s.ProviderDisplayName, false},
		{"urlSyncUX", &s.URLSyncUX, false},
		{"urlAPI", &s.URLAPI, true},
		{"nameServers", &s.NameServers, false},
		{"crit", &s.Crit, false},
	}

	for _, f := range fields {
		// null leaves the zero value, which counts as absent.
		raw, ok := props[f.name]
		if !ok && f.required {
			return nil, fmt.Errorf("%w: %s is missing", ErrEndpoint, f.name)
		}

		if ok && json.Unmarshal(raw, f.dst) != nil {
			return nil, fmt.Errorf("%w: %s has the wrong type", ErrEndpoint, f.name)
		}

		if str, isString := f.dst.(*string); isString && *str == "" && ok && string(raw) != "null" {
			return nil, fmt.Errorf("%w: %s is empty", ErrEndpoint, f.name)
		}
	}

	if err := s.check(); err != nil {
		return nil, err
	}

	for name, raw := range props {
		if !slices.Contains(defined, name) {
			if s.Extensions == nil {
				s.Extensions = map[string]json.RawMessage{}
			}

			s.Extensions[name] = raw
		}
	}

	return s, c.checkCrit(s)
}

// check checks the values of the properties draft-05 defines.
func (s *Settings) check() error {
	switch {
	case !grammar.ID(s.ProviderID):
		return fmt.Errorf("%w: providerId %q is not a dc-id", ErrEndpoint, s.ProviderID)
	case !grammar.AssignableText(s.ProviderName, 1, 255):
		return fmt.Errorf("%w: providerName is not a display name", ErrEndpoint)
	case s.ProviderDisplayName != "" && !grammar.AssignableText(s.ProviderDisplayName, 1, 255):
		return fmt.Errorf("%w: providerDisplayName is not a display name", ErrEndpoint)
	case !validURLPrefix(s.URLAPI):
		return fmt.Errorf("%w: urlAPI %q is not an https URL prefix", ErrEndpoint, s.URLAPI)
	case s.URLSyncUX != "" && !validURLPrefix(s.URLSyncUX):
		return fmt.Errorf("%w: urlSyncUX %q is not an https URL prefix", ErrEndpoint, s.URLSyncUX)
	}

	for _, ns := range s.NameServers {
		if !dnszone.ValidDomainName(ns) {
			return fmt.Errorf("%w: name server %q is not a domain name", ErrEndpoint, ns)
		}
	}

	return nil
}

// checkCrit checks the crit list. A listed property that is absent counts
// as understood (draft-05 Section 7.2.1).
func (c *Client) checkCrit(s *Settings) error {
	if s.Crit != nil && len(s.Crit) == 0 {
		return fmt.Errorf("%w: crit is empty", ErrEndpoint)
	}

	for _, name := range s.Crit {
		if !grammar.PropertyName(name) {
			return fmt.Errorf("%w: crit names %q, which is not a property name", ErrEndpoint, name)
		}

		if _, present := s.Extensions[name]; present && !slices.Contains(c.Understood, name) {
			return fmt.Errorf("%w: %q", ErrUnsupported, name)
		}
	}

	return nil
}
