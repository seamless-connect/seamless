package discovery_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"go.seamlessconnect.org/seamless/dc/discovery"
)

// resolver answers TXT lookups from a map; a missing name does not exist.
type resolver map[string][]string

func (r resolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	records, ok := r[name]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}

	return records, nil
}

// failingResolver fails every lookup as a server failure does.
type failingResolver struct{}

func (failingResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	return nil, &net.DNSError{Err: "server misbehaving", Name: name, IsTemporary: true}
}

// reply is a canned HTTP response.
type reply struct {
	status int
	body   string
}

// server answers requests by URL from a map and records the URLs asked for.
// A URL that is not in the map fails as an unreachable host does, and a
// reply with status 0 hangs until the request's context ends. As with a
// real client, a request whose context has ended fails.
type server struct {
	replies map[string]reply
	asked   []string
}

func (s *server) Do(req *http.Request) (*http.Response, error) {
	url := req.URL.String()
	s.asked = append(s.asked, url)

	if err := req.Context().Err(); err != nil {
		return nil, err
	}

	r, ok := s.replies[url]
	if !ok {
		return nil, errors.New("connection refused")
	}

	if r.status == 0 {
		<-req.Context().Done()

		return nil, req.Context().Err()
	}

	return &http.Response{
		StatusCode: r.status,
		Body:       io.NopCloser(strings.NewReader(r.body)),
		Request:    req,
	}, nil
}

const settingsJSON = `{
	"providerId": "dns.example.net",
	"providerName": "Example DNS",
	"providerDisplayName": "Example DNS Brand",
	"urlSyncUX": "https://connect.example.net/sync",
	"urlAPI": "https://api.example.net/dc",
	"nameServers": ["ns1.example.net", "ns2.example.net"]
}`

func TestDiscover(t *testing.T) {
	srv := &server{replies: map[string]reply{
		"https://connect.example.net/dc/v2/example.com/settings": {200, settingsJSON},
	}}
	c := discovery.Client{
		Resolver: resolver{"_domainconnect.example.com.": {"connect.example.net/dc"}},
		HTTP:     srv,
	}

	got, err := c.Discover(t.Context(), "example.com")
	if err != nil {
		t.Fatal(err)
	}

	want := &discovery.Settings{
		Domain:              "example.com",
		Record:              "connect.example.net/dc",
		ProviderID:          "dns.example.net",
		ProviderName:        "Example DNS",
		ProviderDisplayName: "Example DNS Brand",
		URLSyncUX:           "https://connect.example.net/sync",
		URLAPI:              "https://api.example.net/dc",
		NameServers:         []string{"ns1.example.net", "ns2.example.net"},
	}

	if !reflect.DeepEqual(got, want) {
		t.Errorf("Discover = %+v, want %+v", got, want)
	}

	if got.DisplayName() != "Example DNS Brand" {
		t.Errorf("DisplayName = %q", got.DisplayName())
	}
}

func TestDiscoverDomainForms(t *testing.T) {
	for _, domain := range []string{"Bücher.Example", "xn--bcher-kva.example.", "XN--BCHER-KVA.EXAMPLE"} {
		t.Run(domain, func(t *testing.T) {
			srv := &server{replies: map[string]reply{
				"https://connect.example.net/v2/xn--bcher-kva.example/settings": {200, settingsJSON},
			}}
			c := discovery.Client{
				Resolver: resolver{"_domainconnect.xn--bcher-kva.example.": {"connect.example.net"}},
				HTTP:     srv,
			}

			got, err := c.Discover(t.Context(), domain)
			if err != nil {
				t.Fatal(err)
			}

			if got.Domain != "xn--bcher-kva.example" {
				t.Errorf("Domain = %q", got.Domain)
			}
		})
	}
}

func TestDiscoverRecords(t *testing.T) {
	ok := reply{200, settingsJSON}

	tests := []struct {
		name    string
		records []string
		replies map[string]reply
		want    error  // nil: settings found
		asked   string // the last URL asked for, if any
	}{
		{
			name:    "authority only",
			records: []string{"connect.example.net"},
			replies: map[string]reply{"https://connect.example.net/v2/example.com/settings": ok},
			asked:   "https://connect.example.net/v2/example.com/settings",
		},
		{
			name:    "port and path",
			records: []string{"connect.example.net:8443/a/b"},
			replies: map[string]reply{"https://connect.example.net:8443/a/b/v2/example.com/settings": ok},
			asked:   "https://connect.example.net:8443/a/b/v2/example.com/settings",
		},
		{
			name:    "IPv4 address",
			records: []string{"192.0.2.10"},
			replies: map[string]reply{"https://192.0.2.10/v2/example.com/settings": ok},
			asked:   "https://192.0.2.10/v2/example.com/settings",
		},
		{
			name:    "IPv6 address",
			records: []string{"[2001:db8::10]"},
			replies: map[string]reply{"https://[2001:db8::10]/v2/example.com/settings": ok},
			asked:   "https://[2001:db8::10]/v2/example.com/settings",
		},
		{
			name:    "absolute name",
			records: []string{"connect.example.net."},
			replies: map[string]reply{"https://connect.example.net./v2/example.com/settings": ok},
			asked:   "https://connect.example.net./v2/example.com/settings",
		},
		{
			name:    "path with sub-delims, colon, at and an escape",
			records: []string{"connect.example.net/a!$&'()*+,;=:@%2Fb~"},
			replies: map[string]reply{"https://connect.example.net/a!$&'()*+,;=:@%2Fb~/v2/example.com/settings": ok},
			asked:   "https://connect.example.net/a!$&'()*+,;=:@%2Fb~/v2/example.com/settings",
		},
		{
			name:    "at most three end-points",
			records: []string{"a.example.net", "b.example.net", "c.example.net", "connect.example.net"},
			replies: map[string]reply{"https://connect.example.net/v2/example.com/settings": ok},
			want:    discovery.ErrEndpoint,
			asked:   "https://c.example.net/v2/example.com/settings",
		},
		{
			name:    "404 with a large body",
			records: []string{"connect.example.net"},
			replies: map[string]reply{"https://connect.example.net/v2/example.com/settings": {404, strings.Repeat("x", 70<<10)}},
			want:    discovery.ErrZoneNotFound,
			asked:   "https://connect.example.net/v2/example.com/settings",
		},
		{
			name:    "invalid records are skipped",
			records: []string{"https://bad.example.net", "connect.example.net"},
			replies: map[string]reply{"https://connect.example.net/v2/example.com/settings": ok},
			asked:   "https://connect.example.net/v2/example.com/settings",
		},
		{
			name:    "the next record after a failure",
			records: []string{"down.example.net", "connect.example.net"},
			replies: map[string]reply{"https://connect.example.net/v2/example.com/settings": ok},
			asked:   "https://connect.example.net/v2/example.com/settings",
		},
		{
			name:    "the next record after a 404",
			records: []string{"other.example.net", "connect.example.net"},
			replies: map[string]reply{
				"https://other.example.net/v2/example.com/settings":   {404, ""},
				"https://connect.example.net/v2/example.com/settings": ok,
			},
			asked: "https://connect.example.net/v2/example.com/settings",
		},
		{
			name:    "duplicates are tried once",
			records: []string{"other.example.net", "other.example.net"},
			replies: map[string]reply{"https://other.example.net/v2/example.com/settings": {404, ""}},
			want:    discovery.ErrZoneNotFound,
			asked:   "https://other.example.net/v2/example.com/settings",
		},
		{name: "no records", want: discovery.ErrNoRecord},
		{name: "empty", records: []string{""}, want: discovery.ErrNoRecord},
		{name: "scheme", records: []string{"https://connect.example.net"}, want: discovery.ErrNoRecord},
		{name: "other scheme", records: []string{"http://connect.example.net"}, want: discovery.ErrNoRecord},
		{name: "query", records: []string{"connect.example.net/dc?x=1"}, want: discovery.ErrNoRecord},
		{name: "empty query", records: []string{"connect.example.net?"}, want: discovery.ErrNoRecord},
		{name: "fragment", records: []string{"connect.example.net#x"}, want: discovery.ErrNoRecord},
		{name: "path only", records: []string{"/dc"}, want: discovery.ErrNoRecord},
		{name: "user information", records: []string{"user@connect.example.net"}, want: discovery.ErrNoRecord},
		{name: "space", records: []string{"connect.example.net /dc"}, want: discovery.ErrNoRecord},
		{name: "leading space", records: []string{" connect.example.net"}, want: discovery.ErrNoRecord},
		{name: "control character", records: []string{"connect.example.net/\x00"}, want: discovery.ErrNoRecord},
		{name: "U-label", records: []string{"bücher.example"}, want: discovery.ErrNoRecord},
		{name: "underscore", records: []string{"_dc.example.net"}, want: discovery.ErrNoRecord},
		{name: "single label", records: []string{"localhost"}, want: discovery.ErrNoRecord},
		{name: "empty port", records: []string{"connect.example.net:"}, want: discovery.ErrNoRecord},
		{name: "port 0", records: []string{"connect.example.net:0"}, want: discovery.ErrNoRecord},
		{name: "port leading zero", records: []string{"connect.example.net:0443"}, want: discovery.ErrNoRecord},
		{name: "port too large", records: []string{"connect.example.net:65536"}, want: discovery.ErrNoRecord},
		{name: "IPv6 zone", records: []string{"[fe80::1%25eth0]"}, want: discovery.ErrNoRecord},
		{name: "bad escape", records: []string{"connect.example.net/%zz"}, want: discovery.ErrNoRecord},
		{name: "two trailing dots", records: []string{"connect.example.net.."}, want: discovery.ErrNoRecord},
		{name: "pipe in the path", records: []string{"connect.example.net/a|b"}, want: discovery.ErrNoRecord},
		{name: "backslash in the path", records: []string{`connect.example.net/a\b`}, want: discovery.ErrNoRecord},
		{name: "braces in the path", records: []string{"connect.example.net/a{b}"}, want: discovery.ErrNoRecord},
		{name: "bracket in the path", records: []string{"connect.example.net/a[b"}, want: discovery.ErrNoRecord},
		{name: "quote in the path", records: []string{`connect.example.net/a"b`}, want: discovery.ErrNoRecord},
		{
			name:    "all fail",
			records: []string{"down.example.net"},
			want:    discovery.ErrEndpoint,
			asked:   "https://down.example.net/v2/example.com/settings",
		},
		{
			name:    "server error",
			records: []string{"connect.example.net"},
			replies: map[string]reply{"https://connect.example.net/v2/example.com/settings": {500, settingsJSON}},
			want:    discovery.ErrEndpoint,
			asked:   "https://connect.example.net/v2/example.com/settings",
		},
		{
			name:    "redirect status",
			records: []string{"connect.example.net"},
			replies: map[string]reply{"https://connect.example.net/v2/example.com/settings": {302, ""}},
			want:    discovery.ErrEndpoint,
			asked:   "https://connect.example.net/v2/example.com/settings",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := &server{replies: tt.replies}
			r := resolver{}
			if tt.records != nil {
				r["_domainconnect.example.com."] = tt.records
			}

			c := discovery.Client{Resolver: r, HTTP: srv}

			s, err := c.Discover(t.Context(), "example.com")
			if !errors.Is(err, tt.want) || (tt.want == nil) != (err == nil) {
				t.Fatalf("Discover error = %v, want %v", err, tt.want)
			}

			// The settings name the record they came from: the one asked last.
			if record := strings.TrimSuffix(strings.TrimPrefix(tt.asked, "https://"), "/v2/example.com/settings"); s != nil && s.Record != record {
				t.Errorf("Record = %q, want %q", s.Record, record)
			}

			last := ""
			if len(srv.asked) > 0 {
				last = srv.asked[len(srv.asked)-1]
			}

			if last != tt.asked {
				t.Errorf("last URL asked = %q, want %q (asked %q)", last, tt.asked, srv.asked)
			}

			if tt.name == "duplicates are tried once" && len(srv.asked) != 1 {
				t.Errorf("asked %d times, want once", len(srv.asked))
			}
		})
	}
}

func TestDiscoverErrors(t *testing.T) {
	srv := &server{}
	r := resolver{}

	tests := []struct {
		name   string
		client discovery.Client
		domain string
		want   error
	}{
		{"no resolver", discovery.Client{HTTP: srv}, "example.com", discovery.ErrInvalidInput},
		{"no HTTP client", discovery.Client{Resolver: r}, "example.com", discovery.ErrInvalidInput},
		{"empty domain", discovery.Client{Resolver: r, HTTP: srv}, "", discovery.ErrInvalidInput},
		{"single label", discovery.Client{Resolver: r, HTTP: srv}, "com", discovery.ErrInvalidInput},
		{"underscore", discovery.Client{Resolver: r, HTTP: srv}, "_dc.example.com", discovery.ErrInvalidInput},
		{"space", discovery.Client{Resolver: r, HTTP: srv}, "example .com", discovery.ErrInvalidInput},
		{"slash", discovery.Client{Resolver: r, HTTP: srv}, "example.com/x", discovery.ErrInvalidInput},
		{"bad U-label", discovery.Client{Resolver: r, HTTP: srv}, "☃.example", discovery.ErrInvalidInput},
		{"lookup failure", discovery.Client{Resolver: failingResolver{}, HTTP: srv}, "example.com", discovery.ErrLookup},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tt.client.Discover(t.Context(), tt.domain)
			if !errors.Is(err, tt.want) {
				t.Errorf("Discover error = %v, want %v", err, tt.want)
			}
		})
	}

	if len(srv.asked) != 0 {
		t.Errorf("asked %q, want no requests", srv.asked)
	}
}

// TestDiscoverHang checks that an end-point that hangs leaves the next one
// time to answer.
func TestDiscoverHang(t *testing.T) {
	srv := &server{replies: map[string]reply{
		"https://hang.example.net/v2/example.com/settings": {},
		"https://dc.example.net/v2/example.com/settings":   {200, settingsJSON},
	}}
	c := &discovery.Client{
		Resolver: resolver{"_domainconnect.example.com.": {"hang.example.net", "dc.example.net"}},
		HTTP:     srv,
	}

	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()

	s, err := c.Discover(ctx, "example.com")
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}

	if s.ProviderID != "dns.example.net" {
		t.Errorf("provider %q", s.ProviderID)
	}
}
