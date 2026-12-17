package template_test

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"go.seamlessconnect.org/seamless/dc/dnszone"
	"go.seamlessconnect.org/seamless/dc/template"
	"go.seamlessconnect.org/seamless/internal/compliance"
)

const hosting = `{
	"providerId": "provider.example",
	"providerName": "Example Provider",
	"serviceId": "hosting",
	"serviceName": "Hosting",
	"version": 2,
	"syncPubKeyDomain": "_dc.keys.example",
	"multiInstance": true,
	"records": [
		{"type": "A", "host": "@", "pointsTo": "%ip%", "ttl": 3600},
		{"type": "TXT", "host": "@", "data": "\"v=verify %token%\"", "ttl": "%ttl%",
		 "txtConflictMatchingMode": "Prefix", "txtConflictMatchingPrefix": "v=verify"},
		{"type": "SRV", "name": "@", "service": "_sip", "protocol": "_tcp", "priority": 10,
		 "weight": "20", "port": 5060, "target": "sip.example.net.", "ttl": 300, "groupId": "voip"},
		{"type": "TXT", "host": "x", "data": "y", "ttl": 300, "pointsTo": "ignored"}
	]
}`

func TestParse(t *testing.T) {
	t.Parallel()

	tmpl, err := template.Parse([]byte(hosting), template.Options{})
	if err != nil {
		t.Fatal(err)
	}

	if tmpl.ProviderID != "provider.example" || tmpl.ServiceID != "hosting" || tmpl.Version != 2 ||
		!tmpl.MultiInstance || tmpl.SyncBlock || tmpl.SyncPubKeyDomain != "_dc.keys.example" {
		t.Errorf("template = %+v", tmpl)
	}

	want := []template.Record{
		{Type: dnszone.TypeA, Host: "@", PointsTo: "%ip%", TTL: "3600"},
		{
			Type: dnszone.TypeTXT, Host: "@", Data: `"v=verify %token%"`, TTL: "%ttl%",
			TXTConflictMatchingMode: "Prefix", TXTConflictMatchingPrefix: "v=verify",
		},
		{
			Type: dnszone.TypeSRV, Name: "@", Service: "_sip", Protocol: "_tcp", Priority: "10",
			Weight: "20", Port: "5060", Target: "sip.example.net.", TTL: "300", GroupID: "voip",
		},
		{Type: dnszone.TypeTXT, Host: "x", Data: "y", TTL: "300"}, // pointsTo is not a TXT field
	}

	if !reflect.DeepEqual(tmpl.Records, want) {
		t.Errorf("records:\n got %+v\nwant %+v", tmpl.Records, want)
	}
}

func TestParseErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		edit   func(string) string
		record int
		field  string
	}{
		{"not JSON", func(string) string { return "{" }, -2, ""},
		{"not an object", func(string) string { return "[]" }, -1, ""},
		{"bad providerId", func(s string) string { return strings.Replace(s, "provider.example", "provider example", 1) }, -1, "providerId"},
		{"float version", func(s string) string { return strings.Replace(s, `"version": 2`, `"version": 2.0`, 1) }, -1, "version"},
		{"bad address", func(s string) string { return strings.Replace(s, "%ip%", "192.0.2.300", 1) }, 0, "pointsTo"},
		{"float ttl", func(s string) string { return strings.Replace(s, `"ttl": 3600`, `"ttl": 3600.0`, 1) }, 0, "ttl"},
		{"reserved variable", func(s string) string { return strings.Replace(s, "%token%", "%state%", 1) }, 1, "data"},
		{"stray percent", func(s string) string { return strings.Replace(s, "%token%", "100%", 1) }, 1, "data"},
		{"port too large", func(s string) string { return strings.Replace(s, `"port": 5060`, `"port": 65536`, 1) }, 2, "port"},
		{"bad protocol", func(s string) string { return strings.Replace(s, "_tcp", "_tls", 1) }, 2, "protocol"},
		{"version too large", func(s string) string {
			return strings.Replace(s, `"version": 2`, `"version": 9223372036854775808`, 1)
		}, -1, "version"},
		{"data after the template", func(s string) string { return s + "}" }, -2, ""},
		{"second value", func(s string) string { return s + " {}" }, -2, ""},
	}

	for _, tt := range tests {
		_, err := template.Parse([]byte(tt.edit(hosting)), template.Options{})
		if !errors.Is(err, template.ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", tt.name, err)
			continue
		}

		var te *template.Error
		if tt.record == -2 {
			if errors.As(err, &te) {
				t.Errorf("%s: a decoding error is a *template.Error: %v", tt.name, err)
			}

			continue
		}

		if !errors.As(err, &te) || te.Record != tt.record || te.Field != tt.field {
			t.Errorf("%s: err = %v, want record %d field %s", tt.name, err, tt.record, tt.field)
		}
	}
}

func TestParseCrit(t *testing.T) {
	t.Parallel()

	withCrit := strings.Replace(hosting, `"version": 2,`, `"version": 2, "crit": ["vnd.example.flag"], "vnd.example.flag": true,`, 1)
	if _, err := template.Parse([]byte(withCrit), template.Options{}); !errors.Is(err, template.ErrInvalid) {
		t.Errorf("crit lists an extension that is not understood: err = %v", err)
	}

	if _, err := template.Parse([]byte(withCrit), template.Options{Understood: []string{"vnd.example.flag"}}); err != nil {
		t.Errorf("crit lists an understood extension: %v", err)
	}

	tmpl, err := template.Parse([]byte(withCrit), template.Options{Understood: []string{"vnd.example.flag"}})
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(tmpl.Crit, []string{"vnd.example.flag"}) || string(tmpl.Extensions["vnd.example.flag"]) != "true" ||
		len(tmpl.Extensions) != 1 {
		t.Errorf("Crit = %q, Extensions = %s", tmpl.Crit, tmpl.Extensions)
	}

	record := strings.Replace(hosting, `"pointsTo": "%ip%",`, `"pointsTo": "%ip%", "crit": ["vnd.x"], "vnd.x": {"n": 1},`, 1)

	tmpl, err = template.Parse([]byte(record), template.Options{Understood: []string{"vnd.x"}})
	if err != nil {
		t.Fatal(err)
	}

	if r := tmpl.Records[0]; !slices.Equal(r.Crit, []string{"vnd.x"}) || string(r.Extensions["vnd.x"]) != `{"n":1}` {
		t.Errorf("record Crit = %q, Extensions = %s", r.Crit, r.Extensions)
	}

	absent := strings.Replace(hosting, `"version": 2,`, `"version": 2, "crit": ["vnd.example.flag"],`, 1)
	if _, err := template.Parse([]byte(absent), template.Options{}); err != nil {
		t.Errorf("crit lists an absent name: %v", err)
	}
}

// TestSuiteTemplates parses every template file of the compliance suite.
func TestSuiteTemplates(t *testing.T) {
	t.Parallel()

	for _, ids := range [][2]string{
		{"exampleservice.domainconnect.org", "template1"},
		{"exampleservice.domainconnect.org", "template2"},
		{"exampleservice.domainconnect.org", "templatehostrequired"},
		{"exampleservice.domainconnect.org", "templateredir"},
		{"exampleservice.domainconnect.org", "testmultiinstance"},
	} {
		data, err := compliance.Template(ids[0], ids[1])
		if err != nil {
			t.Fatal(err)
		}

		if _, err := template.Parse(data, template.Options{}); err != nil {
			t.Errorf("%s.%s: %v", ids[0], ids[1], err)
		}
	}
}

func TestTokenize(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   string
		want []template.Token
	}{
		{"", nil},
		{"www", []template.Token{{Text: "www"}}},
		{"%ip%", []template.Token{{Variable: true, Text: "ip"}}},
		{"www.%sub%.x", []template.Token{{Text: "www."}, {Variable: true, Text: "sub"}, {Text: ".x"}}},
		{"100%%", []template.Token{{Text: "100%"}}},
		{"%%a%%%b%", []template.Token{{Text: "%a%"}, {Variable: true, Text: "b"}}},
		{"%a%%b%", []template.Token{{Variable: true, Text: "a"}, {Variable: true, Text: "b"}}},
		{"%a-b_1%", []template.Token{{Variable: true, Text: "a-b_1"}}},
	}

	for _, tt := range tests {
		got, err := template.Tokenize(tt.in)
		if err != nil || !slices.Equal(got, tt.want) {
			t.Errorf("Tokenize(%q) = %+v, %v; want %+v", tt.in, got, err, tt.want)
		}
	}

	for _, bad := range []string{"%", "100%", "%a", "%%%", "%a.b%", "%%a%", "%ü%"} {
		if got, err := template.Tokenize(bad); !errors.Is(err, template.ErrVariableSyntax) {
			t.Errorf("Tokenize(%q) = %+v, %v; want ErrVariableSyntax", bad, got, err)
		}
	}
}

func TestVariables(t *testing.T) {
	t.Parallel()

	got, err := template.Variables("%a%.%b%.%a%")
	if err != nil || !slices.Equal(got, []string{"a", "b", "a"}) {
		t.Errorf("Variables = %q, %v", got, err)
	}
}

func TestParseTXTData(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in, want string
	}{
		{"", ""},
		{`""`, ""},
		{"@", "@"},
		{"v=spf1 ~all", "v=spf1 ~all"},      // unquoted: taken whole
		{`say "hi"`, `say "hi"`},            // a quote inside unquoted data is literal
		{`"v=spf1 " "~all"`, "v=spf1 ~all"}, // quoted strings are joined
		{"  \"a\"\t\"b\" ", "ab"},           // white space outside quotes
		{`"a\"b"`, `a"b`},                   // \X
		{`"\195\188"`, "ü"},                 // \DDD octets, decoded as UTF-8
		{`a\032b`, "a b"},                   // escapes in unquoted data
		{strings.Repeat("x", 300), strings.Repeat("x", 300)}, // no length limit
	}

	for _, tt := range tests {
		got, err := template.ParseTXTData(tt.in)
		if err != nil || got != tt.want {
			t.Errorf("ParseTXTData(%q) = %q, %v; want %q", tt.in, got, err, tt.want)
		}
	}

	for _, bad := range []string{`"open`, `"a"b`, `"a" b`, `a\`, `"\25"`, `"\256"`, `"\255"`, `\²`, `\①`, `\٣`} {
		if got, err := template.ParseTXTData(bad); !errors.Is(err, template.ErrTXTData) {
			t.Errorf("ParseTXTData(%q) = %q, %v; want ErrTXTData", bad, got, err)
		}
	}
}

func ExampleParse() {
	tmpl, err := template.Parse([]byte(`{
		"providerId": "provider.example",
		"providerName": "Example Provider",
		"serviceId": "web",
		"serviceName": "Website",
		"records": [{"type": "A", "host": "www", "pointsTo": "%ip%", "ttl": 3600}]
	}`), template.Options{})
	if err != nil {
		fmt.Println(err)
		return
	}

	for _, r := range tmpl.Records {
		vars, _ := template.Variables(r.PointsTo)
		fmt.Println(r.Type, r.Host, vars)
	}
	// Output: A www [ip]
}
