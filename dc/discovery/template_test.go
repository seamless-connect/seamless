package discovery_test

import (
	"errors"
	"strings"
	"testing"

	"go.seamlessconnect.org/seamless/dc/discovery"
)

func TestSupported(t *testing.T) {
	const url = "https://api.example.net/dc/v2/domainTemplates/providers/service.example/services/web_1"

	tests := []struct {
		name  string
		reply reply
		want  bool
		err   error
	}{
		{"supported", reply{200, ""}, true, nil},
		{"supported with the version", reply{200, `{"version": 3}`}, true, nil},
		{"supported, no content", reply{204, ""}, true, nil},
		{"not supported", reply{404, ""}, false, nil},
		{"not supported, large body", reply{404, strings.Repeat("x", 70<<10)}, false, nil},
		{"server error", reply{500, ""}, false, discovery.ErrEndpoint},
		{"forbidden", reply{403, ""}, false, discovery.ErrEndpoint},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := &server{replies: map[string]reply{url: tt.reply}}
			c := discovery.Client{HTTP: srv}
			s := &discovery.Settings{URLAPI: "https://api.example.net/dc"}

			got, err := c.Supported(t.Context(), s, "service.example", "web_1")
			if got != tt.want || !errors.Is(err, tt.err) || (tt.err == nil) != (err == nil) {
				t.Errorf("Supported = %v, %v; want %v, %v", got, err, tt.want, tt.err)
			}

			if len(srv.asked) != 1 || srv.asked[0] != url {
				t.Errorf("asked %q, want %q", srv.asked, url)
			}
		})
	}
}

func TestSupportedErrors(t *testing.T) {
	s := &discovery.Settings{URLAPI: "https://api.example.net"}

	tests := []struct {
		name       string
		client     discovery.Client
		settings   *discovery.Settings
		providerID string
		serviceID  string
		want       error
	}{
		{"no HTTP client", discovery.Client{}, s, "service.example", "web", discovery.ErrInvalidInput},
		{"empty providerId", discovery.Client{HTTP: &server{}}, s, "", "web", discovery.ErrInvalidInput},
		{"providerId with a slash", discovery.Client{HTTP: &server{}}, s, "service.example/x", "web", discovery.ErrInvalidInput},
		{"serviceId with a query", discovery.Client{HTTP: &server{}}, s, "service.example", "web?x=1", discovery.ErrInvalidInput},
		{
			"settings without urlAPI", discovery.Client{HTTP: &server{}}, &discovery.Settings{},
			"service.example", "web", discovery.ErrInvalidInput,
		},
		{"nil settings", discovery.Client{HTTP: &server{}}, nil, "service.example", "web", discovery.ErrInvalidInput},
		{"unreachable", discovery.Client{HTTP: &server{}}, s, "service.example", "web", discovery.ErrEndpoint},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.client.Supported(t.Context(), tt.settings, tt.providerID, tt.serviceID)
			if got || !errors.Is(err, tt.want) {
				t.Errorf("Supported = %v, %v; want false, %v", got, err, tt.want)
			}
		})
	}
}
