package apply_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"go.seamlessconnect.org/seamless/dc/apply"
	"go.seamlessconnect.org/seamless/dc/dnszone"
	"go.seamlessconnect.org/seamless/dc/template"
)

// parse returns the template with the given records, written as JSON.
func parse(tb testing.TB, records ...string) *template.Template {
	tb.Helper()

	data := `{"providerId": "provider.example", "providerName": "Provider Example",
		"serviceId": "test", "serviceName": "Test", "records": [` + strings.Join(records, ",") + `]}`

	return parseRaw(tb, []byte(data))
}

// parseRaw returns the template written as JSON in data.
func parseRaw(tb testing.TB, data []byte) *template.Template {
	tb.Helper()

	tmpl, err := template.Parse(data, template.Options{})
	if err != nil {
		tb.Fatal(err)
	}

	return tmpl
}

func rr(name string, typ dnszone.Type, ttl uint32, data string) dnszone.Record {
	return dnszone.Record{Name: name, Type: typ, TTL: ttl, Data: data}
}

func sorted(records []dnszone.Record) []string {
	out := make([]string, len(records))
	for i, r := range records {
		out[i] = r.String()
	}

	slices.Sort(out)

	return out
}

func TestTemplateResult(t *testing.T) {
	tmpl := parse(t,
		`{"type": "CNAME", "host": "www", "pointsTo": "%target%", "ttl": 600}`,
		`{"type": "MX", "host": "@", "pointsTo": "mx.example.net", "priority": 10, "ttl": 600}`,
	)
	zone := []dnszone.Record{
		rr("www.example.com.", dnszone.TypeA, 300, "192.0.2.1"),
		rr("example.com.", dnszone.TypeMX, 3600, "10 MX.example.net."),
		rr("example.com.", dnszone.TypeMX, 3600, "20 mx2.example.net."),
		rr("example.com.", dnszone.TypeTXT, 3600, `"v=spf1 -all"`),
	}

	res, err := apply.Template(t.Context(), tmpl, zone, apply.Request{
		Domain: "Example.com",
		Params: map[string]string{"target": "app.example.net"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// The MX record is already there: it is kept with its TTL, and the
	// other MX record is replaced.
	want := map[string][]string{
		"added":   {"www.example.com. 600 CNAME app.example.net."},
		"deleted": {"example.com. 3600 MX 20 mx2.example.net.", "www.example.com. 300 A 192.0.2.1"},
		"zone": {
			`example.com. 3600 MX 10 MX.example.net.`,
			`example.com. 3600 TXT "v=spf1 -all"`,
			"www.example.com. 600 CNAME app.example.net.",
		},
	}

	got := map[string][]string{"added": sorted(res.Added), "deleted": sorted(res.Deleted), "zone": sorted(res.Zone)}

	for _, k := range []string{"added", "deleted", "zone"} {
		if !slices.Equal(got[k], want[k]) {
			t.Errorf("%s = %q, want %q", k, got[k], want[k])
		}
	}
}

// TestTemplateSameAddress checks that a zone record with the address the
// template writes, written another way, is kept with its TTL.
func TestTemplateSameAddress(t *testing.T) {
	tmpl := parse(t,
		`{"type": "AAAA", "host": "@", "pointsTo": "2001:db8::1", "ttl": 600}`,
		`{"type": "AAAA", "host": "www", "pointsTo": "2001:0DB8:0:0:0:0:0:2", "ttl": 600}`,
	)
	zone := []dnszone.Record{
		rr("example.com.", dnszone.TypeAAAA, 3600, "2001:0db8:0:0:0:0:0:1"),
		rr("www.example.com.", dnszone.TypeAAAA, 3600, "2001:db8::2"),
	}

	res, err := apply.Template(t.Context(), tmpl, zone, apply.Request{Domain: "example.com"})
	if err != nil {
		t.Fatal(err)
	}

	if len(res.Added) != 0 || len(res.Deleted) != 0 {
		t.Errorf("added %q, deleted %q; want none", sorted(res.Added), sorted(res.Deleted))
	}
}

// TestTemplateSPF checks the records an SPF merge adds and deletes.
func TestTemplateSPF(t *testing.T) {
	tmpl := parse(t,
		`{"type": "SPFM", "host": "@", "spfRules": "include:b.example.net", "ttl": 600}`,
		`{"type": "SPFM", "host": "@", "spfRules": "+include:A.example.net ?mx"}`,
		`{"type": "SPFM", "host": "mail", "spfRules": "a"}`,
	)
	zone := []dnszone.Record{
		rr("example.com.", dnszone.TypeTXT, 3600, `"v=spf1 include:a.example.net ~mx ~all"`),
		rr("example.com.", dnszone.TypeTXT, 300, `"other"`),
	}

	res, err := apply.Template(t.Context(), tmpl, zone, apply.Request{Domain: "example.com"})
	if err != nil {
		t.Fatal(err)
	}

	// The rules of both SPFM records at the apex are merged once, and the
	// merged record keeps the TTL of the one it replaces. A new SPF record
	// gets the default TTL.
	want := map[string][]string{
		"added": {
			`example.com. 3600 TXT "v=spf1 include:b.example.net include:a.example.net ?mx ~all"`,
			`mail.example.com. 6000 TXT "v=spf1 a ~all"`,
		},
		"deleted": {`example.com. 3600 TXT "v=spf1 include:a.example.net ~mx ~all"`},
	}

	got := map[string][]string{"added": sorted(res.Added), "deleted": sorted(res.Deleted)}
	for _, k := range []string{"added", "deleted"} {
		if !slices.Equal(got[k], want[k]) {
			t.Errorf("%s = %q, want %q", k, got[k], want[k])
		}
	}
}

func TestTemplateSPFErrors(t *testing.T) {
	tmpl := parse(t, `{"type": "SPFM", "host": "@", "spfRules": "include:b.example.net"}`)

	for name, zone := range map[string][]dnszone.Record{
		"two SPF records": {
			rr("example.com.", dnszone.TypeTXT, 300, `"v=spf1 a ~all"`),
			rr("example.com.", dnszone.TypeTXT, 300, `"v=spf1 mx ~all"`),
		},
		"redirect=":    {rr("example.com.", dnszone.TypeTXT, 300, `"v=spf1 redirect=_spf.example.net"`)},
		"invalid term": {rr("example.com.", dnszone.TypeTXT, 300, `"v=spf1 a:%{z}.example.net ~all"`)},
	} {
		if _, err := apply.Template(t.Context(), tmpl, zone, apply.Request{Domain: "example.com"}); !errors.Is(err, apply.ErrInvalidData) {
			t.Errorf("%s: err = %v, want %v", name, err, apply.ErrInvalidData)
		}
	}
}

// TestTemplateApexNS checks that NS records at the apex are not taken for
// a delegation of the names below it, which the suite does not cover.
func TestTemplateApexNS(t *testing.T) {
	tmpl := parse(t,
		`{"type": "A", "host": "www", "pointsTo": "192.0.2.1", "ttl": 300}`,
		`{"type": "TXT", "host": "x.sub", "data": "hello", "ttl": 300}`,
	)
	zone := []dnszone.Record{
		rr("example.com.", dnszone.TypeNS, 3600, "ns1.example.net."),
		rr("sub.example.com.", dnszone.TypeNS, 3600, "ns2.example.net."),
	}

	res, err := apply.Template(t.Context(), tmpl, zone, apply.Request{Domain: "example.com"})
	if err != nil {
		t.Fatal(err)
	}

	want := []string{"sub.example.com. 3600 NS ns2.example.net."}
	if got := sorted(res.Deleted); !slices.Equal(got, want) {
		t.Errorf("deleted = %q, want %q", got, want)
	}
}

func TestTemplateTTL(t *testing.T) {
	tmpl := parse(t,
		`{"type": "TXT", "host": "@", "data": "a", "ttl": 600}`,
		`{"type": "TXT", "host": "@", "data": "b", "ttl": 300}`,
		`{"type": "A", "host": "@", "pointsTo": "192.0.2.1", "ttl": "%ttl%"}`,
	)
	zone := []dnszone.Record{rr("example.com.", dnszone.TypeA, 60, "192.0.2.9")}

	res, err := apply.Template(t.Context(), tmpl, zone, apply.Request{
		Domain: "example.com",
		Params: map[string]string{"ttl": "99999999999999999999"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// New records of one RRset get its lowest TTL; a TTL above 2^31-1 is
	// lowered to it.
	want := []string{
		`example.com. 2147483647 A 192.0.2.1`,
		`example.com. 300 TXT "a"`,
		`example.com. 300 TXT "b"`,
	}

	if got := sorted(res.Added); !slices.Equal(got, want) {
		t.Errorf("added = %q, want %q", got, want)
	}
}

func TestTemplateErrors(t *testing.T) {
	a := `{"type": "A", "host": "%h%", "pointsTo": "%ip%", "ttl": 300}`
	params := map[string]string{"h": "www", "ip": "192.0.2.1"}
	long := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + ".example"

	tests := []struct {
		name string
		tmpl *template.Template
		req  apply.Request
		want error
	}{
		{
			name: "missing parameter",
			tmpl: parse(t, a),
			req:  apply.Request{Domain: "example.com", Params: map[string]string{"h": "www"}},
			want: apply.ErrMissingParameter,
		},
		{
			name: "invalid domain",
			tmpl: parse(t, a),
			req:  apply.Request{Domain: "example..com", Params: params},
			want: apply.ErrInvalidData,
		},
		{
			name: "invalid host",
			tmpl: parse(t, a),
			req:  apply.Request{Domain: "example.com", Host: "a b", Params: params},
			want: apply.ErrInvalidData,
		},
		{
			name: "IPv6 address in an A record",
			tmpl: parse(t, a),
			req:  apply.Request{Domain: "example.com", Params: map[string]string{"h": "www", "ip": "2001:db8::1"}},
			want: apply.ErrInvalidData,
		},
		{
			name: "@ from a variable",
			tmpl: parse(t, a),
			req:  apply.Request{Domain: "example.com", Params: map[string]string{"h": "@", "ip": "192.0.2.1"}},
			want: apply.ErrInvalidData,
		},
		{
			name: "group id matching no record",
			tmpl: parse(t, `{"type": "A", "host": "@", "pointsTo": "192.0.2.1", "ttl": 300, "groupId": "g1"}`),
			req:  apply.Request{Domain: "example.com", GroupIDs: []string{"g2"}},
			want: apply.ErrGroupID,
		},
		{
			name: "CNAME and A at one name",
			tmpl: parse(t,
				`{"type": "CNAME", "host": "www", "pointsTo": "app.example.net", "ttl": 300}`,
				`{"type": "A", "host": "www", "pointsTo": "192.0.2.1", "ttl": 300}`,
			),
			req:  apply.Request{Domain: "example.com"},
			want: apply.ErrConflict,
		},
		{
			name: "record below an NS record of the template",
			tmpl: parse(t,
				`{"type": "NS", "host": "sub", "pointsTo": "ns.example.net", "ttl": 300}`,
				`{"type": "TXT", "host": "x.sub", "data": "hello", "ttl": 300}`,
			),
			req:  apply.Request{Domain: "example.com"},
			want: apply.ErrConflict,
		},
		{
			// The domain and the host are valid names, but the owner name
			// they make is 260 octets long.
			name: "owner name too long",
			tmpl: parse(t, a),
			req:  apply.Request{Domain: long, Params: map[string]string{"h": strings.Repeat("d", 60), "ip": "192.0.2.1"}},
			want: apply.ErrInvalidData,
		},
		{
			name: "SRV owner name too long",
			tmpl: parse(t, `{"type": "SRV", "name": "%n%", "service": "_sip", "protocol": "_tcp",
				"priority": 10, "weight": 20, "port": 5060, "target": "sip.example.net", "ttl": 300}`),
			req:  apply.Request{Domain: long, Params: map[string]string{"n": strings.Repeat("d", 50)}},
			want: apply.ErrInvalidData,
		},
		{
			name: "line break in data of another type",
			tmpl: parse(t, `{"type": "CAA", "host": "@", "data": "0 issue \"%ca%\"", "ttl": 300}`),
			req: apply.Request{Domain: "example.com", Params: map[string]string{
				"ca": "ca.example.net\"\nexample.com. 300 A 192.0.2.66",
			}},
			want: apply.ErrInvalidData,
		},
		{
			name: "redirect without Redirect",
			tmpl: parse(t, `{"type": "REDIR301", "host": "@", "target": "https://www.example.com/"}`),
			req:  apply.Request{Domain: "example.com"},
			want: apply.ErrUnsupported,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := apply.Template(t.Context(), tt.tmpl, nil, tt.req)
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}

			if res != nil {
				t.Errorf("result = %v, want nil", res)
			}
		})
	}
}

func TestTemplateFlags(t *testing.T) {
	tmpl := parse(t, `{"type": "A", "host": "@", "pointsTo": "192.0.2.1", "ttl": 300}`)

	tmpl.HostRequired = true
	if _, err := apply.Template(t.Context(), tmpl, nil, apply.Request{Domain: "example.com"}); !errors.Is(err, apply.ErrHostRequired) {
		t.Errorf("hostRequired without host: err = %v, want %v", err, apply.ErrHostRequired)
	}

	tmpl.HostRequired = false
	tmpl.SyncBlock = true

	if _, err := apply.Template(t.Context(), tmpl, nil, apply.Request{Domain: "example.com"}); !errors.Is(err, apply.ErrTemplate) {
		t.Errorf("syncBlock, synchronous: err = %v, want %v", err, apply.ErrTemplate)
	}

	if _, err := apply.Template(t.Context(), tmpl, nil, apply.Request{Domain: "example.com", Async: true}); err != nil {
		t.Errorf("syncBlock, asynchronous: err = %v, want nil", err)
	}
}

func ExampleTemplate() {
	tmpl, err := template.Parse([]byte(`{
		"providerId": "provider.example", "providerName": "Provider Example",
		"serviceId": "website", "serviceName": "Website",
		"records": [
			{"type": "A", "host": "@", "pointsTo": "%ip%", "ttl": 600},
			{"type": "CNAME", "host": "www", "pointsTo": "@", "ttl": 600}
		]
	}`), template.Options{})
	if err != nil {
		fmt.Println(err)
		return
	}

	zone := []dnszone.Record{
		{Name: "example.com.", Type: dnszone.TypeA, TTL: 3600, Data: "192.0.2.9"},
		{Name: "example.com.", Type: dnszone.TypeMX, TTL: 3600, Data: "10 mx.example.net."},
	}

	res, err := apply.Template(context.Background(), tmpl, zone, apply.Request{
		Domain: "example.com",
		Params: map[string]string{"ip": "192.0.2.1"},
	})
	if err != nil {
		fmt.Println(err)
		return
	}

	for _, r := range res.Deleted {
		fmt.Println("delete", r)
	}

	for _, r := range res.Added {
		fmt.Println("add   ", r)
	}

	// Output:
	// delete example.com. 3600 A 192.0.2.9
	// add    example.com. 600 A 192.0.2.1
	// add    www.example.com. 600 CNAME example.com.
}
