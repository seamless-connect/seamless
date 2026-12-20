package discovery_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"go.seamlessconnect.org/seamless/dc/discovery"
)

const settingsURL = "https://connect.example.net/v2/example.com/settings"

// discover runs Discover for example.com against a settings response body.
func discover(t *testing.T, c discovery.Client, body string) (*discovery.Settings, error) {
	t.Helper()

	c.Resolver = resolver{"_domainconnect.example.com.": {"connect.example.net"}}
	c.HTTP = &server{replies: map[string]reply{settingsURL: {200, body}}}

	return c.Discover(t.Context(), "example.com")
}

// minimal returns a settings object with the required properties and the
// given extra members, which may replace them.
func minimal(extra string) string {
	base := `"providerId": "dns.example.net", "providerName": "Example DNS", "urlAPI": "https://api.example.net"`
	if extra == "" {
		return "{" + base + "}"
	}

	return "{" + base + ", " + extra + "}"
}

func TestSettingsMinimal(t *testing.T) {
	got, err := discover(t, discovery.Client{}, minimal(""))
	if err != nil {
		t.Fatal(err)
	}

	want := &discovery.Settings{
		Domain:       "example.com",
		Record:       "connect.example.net",
		ProviderID:   "dns.example.net",
		ProviderName: "Example DNS",
		URLAPI:       "https://api.example.net",
	}

	if !reflect.DeepEqual(got, want) {
		t.Errorf("Discover = %+v, want %+v", got, want)
	}

	if got.DisplayName() != "Example DNS" {
		t.Errorf("DisplayName = %q, want the provider name", got.DisplayName())
	}
}

func TestSettingsExtensions(t *testing.T) {
	got, err := discover(t, discovery.Client{}, minimal(
		`"vnd.example.contact": {"email": "support@example.net"}, "urlAsyncUX": "https://connect.example.net/async", "width": 750`))
	if err != nil {
		t.Fatal(err)
	}

	want := map[string]json.RawMessage{
		"vnd.example.contact": json.RawMessage(`{"email": "support@example.net"}`),
		"urlAsyncUX":          json.RawMessage(`"https://connect.example.net/async"`),
		"width":               json.RawMessage(`750`),
	}

	if !reflect.DeepEqual(got.Extensions, want) {
		t.Errorf("Extensions = %s, want %s", got.Extensions, want)
	}
}

func TestSettingsCrit(t *testing.T) {
	tests := []struct {
		name       string
		extra      string
		understood []string
		want       error
	}{
		{name: "defined properties", extra: `"crit": ["urlAPI", "providerId", "crit"]`},
		{name: "absent property", extra: `"crit": ["vnd.example.euSyncUX"]`},
		{
			name:       "understood property",
			extra:      `"vnd.example.euSyncUX": "https://eu.example.net", "crit": ["vnd.example.euSyncUX"]`,
			understood: []string{"vnd.example.euSyncUX"},
		},
		{
			name:  "property not understood",
			extra: `"vnd.example.euSyncUX": "https://eu.example.net", "crit": ["vnd.example.euSyncUX"]`,
			want:  discovery.ErrUnsupported,
		},
		{
			name:  "reserved property not understood",
			extra: `"urlAsyncUX": "https://connect.example.net/async", "crit": ["urlAsyncUX"]`,
			want:  discovery.ErrUnsupported,
		},
		{name: "empty", extra: `"crit": []`, want: discovery.ErrEndpoint},
		{name: "not a property name", extra: `"crit": ["url-API"]`, want: discovery.ErrEndpoint},
		{name: "empty name", extra: `"crit": [""]`, want: discovery.ErrEndpoint},
		{name: "not a list", extra: `"crit": "urlAPI"`, want: discovery.ErrEndpoint},
		{name: "null", extra: `"crit": null`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := discover(t, discovery.Client{Understood: tt.understood}, minimal(tt.extra))
			if !errors.Is(err, tt.want) || (tt.want == nil) != (err == nil) {
				t.Errorf("Discover error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestSettingsInvalid(t *testing.T) {
	long := strings.Repeat("a", 64)
	name256 := strings.Repeat("n", 256)

	tests := []struct {
		name string
		body string
	}{
		{"not JSON", `providerId=dns.example.net`},
		{"truncated", `{"providerId": "dns.example.net"`},
		{"array", `[]`},
		{"null", `null`},
		{"string", `"settings"`},
		{"no providerId", `{"providerName": "Example DNS", "urlAPI": "https://api.example.net"}`},
		{"no providerName", `{"providerId": "dns.example.net", "urlAPI": "https://api.example.net"}`},
		{"no urlAPI", `{"providerId": "dns.example.net", "providerName": "Example DNS"}`},
		{"null providerId", minimal(`"providerId": null`)},
		{"providerId a number", minimal(`"providerId": 5`)},
		{"providerId empty", minimal(`"providerId": ""`)},
		{"providerId too long", minimal(`"providerId": "` + long + `"`)},
		{"providerId with a space", minimal(`"providerId": "dns example"`)},
		{"providerName empty", minimal(`"providerName": ""`)},
		{"providerName too long", minimal(`"providerName": "` + name256 + `"`)},
		{"providerName with a control character", minimal(`"providerName": "Example\u0000DNS"`)},
		{"providerName with a noncharacter", minimal(`"providerName": "Example\ufffeDNS"`)},
		{"providerDisplayName with DEL", minimal(`"providerDisplayName": "Example\u007f"`)},
		{"providerDisplayName a list", minimal(`"providerDisplayName": ["Example"]`)},
		{"urlAPI http", minimal(`"urlAPI": "http://api.example.net"`)},
		{"urlAPI no authority", minimal(`"urlAPI": "https:///dc"`)},
		{"urlAPI relative", minimal(`"urlAPI": "api.example.net"`)},
		{"urlAPI query", minimal(`"urlAPI": "https://api.example.net/?x=1"`)},
		{"urlAPI query without a path", minimal(`"urlAPI": "https://api.example.net?x=1"`)},
		{"urlAPI fragment without a path", minimal(`"urlAPI": "https://api.example.net#x"`)},
		{"urlAPI empty query", minimal(`"urlAPI": "https://api.example.net/?"`)},
		{"urlAPI fragment", minimal(`"urlAPI": "https://api.example.net/#x"`)},
		{"urlAPI user information", minimal(`"urlAPI": "https://user@api.example.net"`)},
		{"urlAPI space", minimal(`"urlAPI": "https://api.example.net/a b"`)},
		{"urlAPI bad host", minimal(`"urlAPI": "https://api_example.net"`)},
		{"urlAPI IPv6 zone", minimal(`"urlAPI": "https://[fe80::1%25eth0]/"`)},
		{"urlAPI bad port", minimal(`"urlAPI": "https://api.example.net:99999"`)},
		{"urlSyncUX http", minimal(`"urlSyncUX": "http://connect.example.net"`)},
		{"urlSyncUX empty", minimal(`"urlSyncUX": ""`)},
		{"providerDisplayName empty", minimal(`"providerDisplayName": ""`)},
		{"urlAPI pipe in the path", minimal(`"urlAPI": "https://api.example.net/a|b"`)},
		{"urlAPI caret in the path", minimal(`"urlAPI": "https://api.example.net/a^b"`)},
		{"urlSyncUX query", minimal(`"urlSyncUX": "https://connect.example.net/sync?x=1"`)},
		{"nameServers a string", minimal(`"nameServers": "ns1.example.net"`)},
		{"nameServers with a bad name", minimal(`"nameServers": ["ns1.example.net", "ns 2.example.net"]`)},
		{"nameServers with an address", minimal(`"nameServers": ["192.0.2.53"]`)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := discover(t, discovery.Client{}, tt.body)
			if !errors.Is(err, discovery.ErrEndpoint) || !strings.HasPrefix(err.Error(), "discovery: ") {
				t.Errorf("Discover error = %v, want ErrEndpoint", err)
			}
		})
	}
}

func TestSettingsAccepted(t *testing.T) {
	tests := []struct {
		name  string
		extra string
	}{
		{"https scheme in upper case", `"urlAPI": "HTTPS://api.example.net"`},
		{"urlAPI with a port and path", `"urlAPI": "https://api.example.net:8443/dc/"`},
		{"urlAPI with an address", `"urlAPI": "https://[2001:db8::1]/dc"`},
		{"providerName with Unicode and a tab", `"providerName": "Bücher\tDNS"`},
		{"providerName of 255 characters", `"providerName": "` + strings.Repeat("ü", 255) + `"`},
		{"null optional properties", `"urlSyncUX": null, "nameServers": null, "providerDisplayName": null`},
		{"absolute urlAPI host", `"urlAPI": "https://api.example.net./dc"`},
		{"U-label name server", `"nameServers": ["ns1.bücher.example"]`},
		{"unknown property that is not a property name", `"provider-id": 1`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := discover(t, discovery.Client{}, minimal(tt.extra)); err != nil {
				t.Errorf("Discover error = %v, want none", err)
			}
		})
	}
}

func TestSettingsTooLarge(t *testing.T) {
	_, err := discover(t, discovery.Client{}, minimal(`"vnd.example.pad": "`+strings.Repeat("x", 64<<10)+`"`))
	if !errors.Is(err, discovery.ErrEndpoint) || !strings.Contains(err.Error(), "response over 65536 bytes") {
		t.Errorf("Discover error = %v, want ErrEndpoint for the size", err)
	}
}

func TestSettingsStatus(t *testing.T) {
	c := discovery.Client{
		Resolver: resolver{"_domainconnect.example.com.": {"connect.example.net"}},
		HTTP:     &server{replies: map[string]reply{settingsURL: {503, settingsJSON}}},
	}

	_, err := c.Discover(t.Context(), "example.com")
	if !errors.Is(err, discovery.ErrEndpoint) || !strings.Contains(err.Error(), "status 503") {
		t.Errorf("Discover error = %v, want ErrEndpoint with the status", err)
	}
}
