package apply_test

import (
	"errors"
	"slices"
	"testing"

	"go.seamlessconnect.org/seamless/dc/apply"
	"go.seamlessconnect.org/seamless/dc/dnszone"
)

// servers are the records of a provider's redirect servers.
var servers = &apply.Redirect{Records: []dnszone.Record{
	{Type: dnszone.TypeA, TTL: 600, Data: "192.0.2.250"},
	{Type: dnszone.TypeAAAA, TTL: 600, Data: "2001:DB8::250"},
}}

// The expected zone was checked against DomainConnectApplyZone with the
// same records as redirect_records. It gives the records at old the ttl of
// the REDIR302 record, a field draft-05 does not define for it and its own
// template check ignores; here they keep the provider's TTL.
func TestTemplateRedirect(t *testing.T) {
	tmpl := parse(t,
		`{"type": "REDIR301", "host": "@", "target": "http://www.%fqdn%"}`,
		`{"type": "REDIR302", "host": "old", "target": "https://%target%/path", "ttl": 300}`,
		`{"type": "A", "host": "www", "pointsTo": "192.0.2.1", "ttl": 300}`,
	)
	zone := []dnszone.Record{
		rr("example.com.", dnszone.TypeA, 3600, "192.0.2.9"),
		rr("example.com.", dnszone.TypeMX, 3600, "10 mx.example.net."),
		rr("example.com.", dnszone.TypeAAAA, 900, "2001:db8::250"),
		rr("old.example.com.", dnszone.TypeCNAME, 3600, "other.example.net."),
		rr("old.example.com.", dnszone.TypeREDIR301, 0, "http://a.example.net"),
	}

	res, err := apply.Template(t.Context(), tmpl, zone, apply.Request{
		Domain:   "example.com",
		Params:   map[string]string{"target": "example.net"},
		Redirect: servers,
	})
	if err != nil {
		t.Fatal(err)
	}

	want := []string{
		"example.com. 3600 MX 10 mx.example.net.",
		"example.com. 600 A 192.0.2.250",
		"example.com. 900 AAAA 2001:db8::250",
		"example.com. REDIR301 http://www.example.com",
		"old.example.com. 600 A 192.0.2.250",
		"old.example.com. 600 AAAA 2001:db8::250",
		"old.example.com. REDIR302 https://example.net/path",
		"www.example.com. 300 A 192.0.2.1",
	}

	if got := sorted(res.Zone); !slices.Equal(got, want) {
		t.Errorf("zone =\n%q\nwant\n%q", got, want)
	}

	wantDeleted := []string{
		"example.com. 3600 A 192.0.2.9",
		"old.example.com. 3600 CNAME other.example.net.",
		"old.example.com. REDIR301 http://a.example.net",
	}

	if got := sorted(res.Deleted); !slices.Equal(got, wantDeleted) {
		t.Errorf("deleted = %q, want %q", got, wantDeleted)
	}
}

// Without records of its own, a redirect still replaces the A, AAAA and
// CNAME records at its owner name: they would point elsewhere.
func TestTemplateRedirectWithoutRecords(t *testing.T) {
	tmpl := parse(t, `{"type": "REDIR301", "host": "www", "target": "https://example.net/"}`)
	zone := []dnszone.Record{
		rr("www.example.com.", dnszone.TypeA, 300, "192.0.2.9"),
		rr("www.example.com.", dnszone.TypeAAAA, 300, "2001:db8::9"),
		rr("www.example.com.", dnszone.TypeTXT, 300, `"keep"`),
	}

	res, err := apply.Template(t.Context(), tmpl, zone, apply.Request{Domain: "example.com", Redirect: &apply.Redirect{}})
	if err != nil {
		t.Fatal(err)
	}

	want := []string{`www.example.com. 300 TXT "keep"`, "www.example.com. REDIR301 https://example.net/"}
	if got := sorted(res.Zone); !slices.Equal(got, want) {
		t.Errorf("zone = %q, want %q", got, want)
	}
}

func TestTemplateRedirectErrors(t *testing.T) {
	tests := []struct {
		name     string
		records  []string
		target   string
		redirect *apply.Redirect
		want     error
	}{
		{
			name:     "CNAME at the redirect",
			records:  []string{`{"type": "CNAME", "host": "www", "pointsTo": "app.example.net", "ttl": 300}`},
			target:   "https://example.net/",
			redirect: &apply.Redirect{},
			want:     apply.ErrConflict,
		},
		{
			name:     "CNAME redirect record",
			target:   "https://example.net/",
			redirect: &apply.Redirect{Records: []dnszone.Record{{Type: dnszone.TypeCNAME, TTL: 300, Data: "redirect.example.net."}}},
			want:     apply.ErrInvalidData,
		},
		{
			name:     "TXT redirect record",
			target:   "https://example.net/",
			redirect: &apply.Redirect{Records: []dnszone.Record{{Type: dnszone.TypeTXT, TTL: 300, Data: "2001:db8::1"}}},
			want:     apply.ErrInvalidData,
		},
		{
			name:     "IPv6 address in an A redirect record",
			target:   "https://example.net/",
			redirect: &apply.Redirect{Records: []dnszone.Record{{Type: dnszone.TypeA, TTL: 300, Data: "2001:db8::1"}}},
			want:     apply.ErrInvalidData,
		},
		{name: "empty target", target: "", redirect: servers, want: apply.ErrInvalidData},
		{name: "no scheme", target: "example.net", redirect: servers, want: apply.ErrInvalidData},
		{name: "ftp", target: "ftp://example.net/", redirect: servers, want: apply.ErrInvalidData},
		{name: "javascript", target: "javascript:alert(1)", redirect: servers, want: apply.ErrInvalidData},
		{name: "single label host", target: "http://localhost/", redirect: servers, want: apply.ErrInvalidData},
		{name: "space", target: "http://example.net/a b", redirect: servers, want: apply.ErrInvalidData},
		{name: "line break", target: "http://example.net/\nx", redirect: servers, want: apply.ErrInvalidData},
		{name: "port out of range", target: "http://example.net:99999/", redirect: servers, want: apply.ErrInvalidData},
		{name: "empty port", target: "http://example.net:/", redirect: servers, want: apply.ErrInvalidData},
		{name: "IPv6 without brackets", target: "http://2001:db8::1/", redirect: servers, want: apply.ErrInvalidData},
		{name: "IPv6 with a zone", target: "http://[fe80::1%25eth0]/", redirect: servers, want: apply.ErrInvalidData},
		{name: "no host", target: "http:example.net", redirect: servers, want: apply.ErrInvalidData},
		{name: "underscore host", target: "http://_dc.example.net/", redirect: servers, want: apply.ErrInvalidData},
		{name: "malformed escape", target: "http://example.net/%zz", redirect: servers, want: apply.ErrInvalidData},
		{name: "malformed escape in the query", target: "http://example.net/?q=%zz", redirect: servers, want: apply.ErrInvalidData},
		{name: "truncated escape", target: "http://example.net/?q=%2", redirect: servers, want: apply.ErrInvalidData},
		{name: "user information", target: "https://destination.example@other.example/", redirect: servers, want: apply.ErrInvalidData},
		{name: "port with a leading zero", target: "http://example.net:00080/", redirect: servers, want: apply.ErrInvalidData},
		{name: "escapes", target: "http://example.net/a%2Fb?q=%20x", redirect: servers},
		{name: "http", target: "http://example.net", redirect: servers},
		{name: "https with port, query and fragment", target: "HTTPS://Example.net:8443/a?b=c#d", redirect: servers},
		{name: "IPv4 host", target: "http://192.0.2.1/", redirect: servers},
		{name: "IPv6 host", target: "http://[2001:db8::1]/", redirect: servers},
		{name: "U-label host", target: "https://bücher.example/", redirect: servers},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			records := append([]string{`{"type": "REDIR301", "host": "www", "target": "%url%"}`}, tt.records...)
			_, err := apply.Template(t.Context(), parse(t, records...), nil, apply.Request{
				Domain:   "example.com",
				Params:   map[string]string{"url": tt.target},
				Redirect: tt.redirect,
			})

			if !errors.Is(err, tt.want) {
				t.Errorf("Template error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestTemplateRedirectTTLLimit(t *testing.T) {
	tmpl := parse(t, `{"type": "REDIR301", "host": "www", "target": "https://example.net/"}`)
	redirect := &apply.Redirect{Records: []dnszone.Record{{Type: dnszone.TypeA, TTL: 4294967295, Data: "192.0.2.250"}}}

	res, err := apply.Template(t.Context(), tmpl, nil, apply.Request{Domain: "example.com", Redirect: redirect})
	if err != nil {
		t.Fatal(err)
	}

	want := []string{"www.example.com. 2147483647 A 192.0.2.250", "www.example.com. REDIR301 https://example.net/"}
	if got := sorted(res.Zone); !slices.Equal(got, want) {
		t.Errorf("zone = %q, want %q", got, want)
	}
}
