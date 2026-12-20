package dnsimple_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"go.seamlessconnect.org/seamless/dc/dnszone"
	"go.seamlessconnect.org/seamless/provider"
	"go.seamlessconnect.org/seamless/provider/dnsimple"
)

const (
	token   = "test-token"
	account = "1010"
	api     = "https://api.dnsimple.com/v2/1010/"
)

// reply is a canned HTTP response.
type reply struct {
	status int
	body   string
}

// server answers requests by URL from a map and records the URLs asked for.
// A URL that is not in the map fails as an unreachable host does. It fails
// the test for a request that is not an authorized GET.
type server struct {
	t       *testing.T
	replies map[string]reply
	asked   []string
}

func (s *server) Do(req *http.Request) (*http.Response, error) {
	url := req.URL.String()
	s.asked = append(s.asked, url)

	if req.Method != http.MethodGet || req.Header.Get("Authorization") != "Bearer "+token || req.Header.Get("Accept") != "application/json" {
		s.t.Errorf("request %s %s with headers %v", req.Method, url, req.Header)
	}

	r, ok := s.replies[url]
	if !ok {
		return nil, errors.New("connection refused")
	}

	return &http.Response{
		StatusCode: r.status,
		Body:       io.NopCloser(strings.NewReader(r.body)),
		Request:    req,
	}, nil
}

func client(t *testing.T, replies map[string]reply) (*dnsimple.Client, *server) {
	t.Helper()

	s := &server{t: t, replies: replies}

	return &dnsimple.Client{HTTP: s, Token: token, Account: account}, s
}

// nsResolver answers every NS lookup with the same name servers.
type nsResolver []string

func (r nsResolver) LookupNS(context.Context, string) ([]*net.NS, error) {
	ns := make([]*net.NS, 0, len(r))
	for _, h := range r {
		ns = append(ns, &net.NS{Host: h})
	}

	return ns, nil
}

func TestProvider(t *testing.T) {
	tests := []struct {
		name    string
		servers nsResolver
		claimed bool
	}{
		{name: "current", servers: nsResolver{"ns1.dnsimple-edge.com.", "ns2.dnsimple-edge.net.", "ns3.dnsimple-edge.io.", "ns4.dnsimple-edge.org."}, claimed: true},
		{name: "older", servers: nsResolver{"ns1.dnsimple.com.", "ns2.dnsimple.com.", "ns3.dnsimple.com.", "ns4.dnsimple.com."}, claimed: true},
		{name: "mixed with another provider", servers: nsResolver{"ns1.dnsimple.com.", "ns1.example.net."}},
		{name: "look-alike", servers: nsResolver{"ns1.notdnsimple.com."}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reg, err := provider.NewRegistry(tt.servers, dnsimple.Provider())
			if err != nil {
				t.Fatal(err)
			}

			claim, err := reg.Discover(t.Context(), "example.com")
			if !tt.claimed {
				if !errors.Is(err, provider.ErrNoClaim) {
					t.Fatalf("got %v, %v; want ErrNoClaim", claim, err)
				}

				return
			}

			if err != nil || claim.Provider.ID != "dnsimple" {
				t.Fatalf("got %v, %v; want a claim by dnsimple", claim, err)
			}
		})
	}
}

func TestCheckZone(t *testing.T) {
	zone := func(name string, active, secondary bool) reply {
		return reply{http.StatusOK, `{"data":{"id":1,"account_id":1010,"name":"` + name + `","reverse":false,"secondary":` +
			map[bool]string{true: "true", false: "false"}[secondary] + `,"active":` +
			map[bool]string{true: "true", false: "false"}[active] + `}}`}
	}

	tests := []struct {
		name  string
		reply reply
		err   error
		in    string
	}{
		{name: "active primary", reply: zone("example.com", true, false)},
		{name: "name in another case", reply: zone("Example.com", true, false)},
		{name: "not in the account", reply: reply{http.StatusNotFound, `{"message":"Zone 'example.com' not found"}`}, err: provider.ErrZoneNotFound},
		{name: "secondary", reply: zone("example.com", true, true), err: provider.ErrZoneNotFound},
		{name: "inactive", reply: zone("example.com", false, false), err: provider.ErrZoneNotFound},
		{name: "another zone", reply: zone("example.net", true, false), err: provider.ErrAPI},
		{name: "token refused", reply: reply{http.StatusUnauthorized, `{"message":"Authentication failed"}`}, err: provider.ErrUnauthorized},
		{name: "rate limited", reply: reply{http.StatusTooManyRequests, `{"message":"quota exceeded"}`}, err: provider.ErrRateLimited},
		{name: "server error", reply: reply{http.StatusInternalServerError, `{"message":"Something broke"}`}, err: provider.ErrAPI, in: `"Something broke"`},
		{name: "long message", reply: reply{http.StatusBadRequest, `{"message":"` + strings.Repeat("x", 300) + `"}`}, err: provider.ErrAPI, in: strings.Repeat("x", 200) + `..."`},
		{name: "error without JSON", reply: reply{http.StatusBadGateway, `<html>`}, err: provider.ErrAPI, in: "status 502"},
		{name: "invalid JSON", reply: reply{http.StatusOK, `{"data":`}, err: provider.ErrAPI},
		{name: "answer too large", reply: reply{http.StatusOK, `{"data":{"name":"` + strings.Repeat("x", 1<<20) + `"}}`}, err: provider.ErrAPI, in: "over"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, s := client(t, map[string]reply{api + "zones/example.com": tt.reply})

			err := c.CheckZone(t.Context(), "Example.com.")
			if tt.err == nil {
				if err != nil {
					t.Fatal(err)
				}

				return
			}

			if !errors.Is(err, tt.err) {
				t.Fatalf("got %v; want %v", err, tt.err)
			}

			if !strings.HasPrefix(err.Error(), "dnsimple: ") || !strings.Contains(err.Error(), tt.in) {
				t.Errorf("error %q: want the package name and %q", err, tt.in)
			}

			if len(s.asked) != 1 {
				t.Errorf("asked %v", s.asked)
			}
		})
	}
}

func TestCheckZoneUnreachable(t *testing.T) {
	c, _ := client(t, nil)

	if err := c.CheckZone(t.Context(), "example.com"); !errors.Is(err, provider.ErrAPI) {
		t.Fatalf("got %v; want ErrAPI", err)
	}
}

func TestSandbox(t *testing.T) {
	c, s := client(t, map[string]reply{
		"https://api.sandbox.dnsimple.com/v2/1010/zones/xn--bcher-kva.example": {http.StatusOK, `{"data":{"name":"xn--bcher-kva.example","active":true}}`},
	})
	c.Sandbox = true

	if err := c.CheckZone(t.Context(), "bücher.example"); err != nil {
		t.Fatal(err, s.asked)
	}
}

func TestConfig(t *testing.T) {
	s := &server{t: t}

	tests := []struct {
		name string
		c    dnsimple.Client
		zone string
	}{
		{name: "no HTTP client", c: dnsimple.Client{Token: token, Account: account}, zone: "example.com"},
		{name: "no token", c: dnsimple.Client{HTTP: s, Account: account}, zone: "example.com"},
		{name: "no account", c: dnsimple.Client{HTTP: s, Token: token}, zone: "example.com"},
		{name: "account with a path", c: dnsimple.Client{HTTP: s, Token: token, Account: "1010/zones"}, zone: "example.com"},
		{name: "account in letters", c: dnsimple.Client{HTTP: s, Token: token, Account: "abc"}, zone: "example.com"},
		{name: "invalid zone", c: dnsimple.Client{HTTP: s, Token: token, Account: account}, zone: "../x"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, err := range []error{
				tt.c.CheckZone(t.Context(), tt.zone),
				func() error { _, err := tt.c.Records(t.Context(), tt.zone); return err }(),
			} {
				if !errors.Is(err, provider.ErrInvalidInput) || !strings.HasPrefix(err.Error(), "dnsimple: ") {
					t.Errorf("got %v; want ErrInvalidInput", err)
				}
			}
		})
	}

	if len(s.asked) != 0 {
		t.Errorf("asked %v", s.asked)
	}
}

const (
	page1 = `{"data":[
		{"id":1,"zone_id":"example.com","parent_id":null,"name":"","content":"ns1.dnsimple-edge.com admin.dnsimple.com 1458642070 86400 7200 604800 300","ttl":3600,"priority":null,"type":"SOA","regions":["global"],"system_record":true},
		{"id":2,"zone_id":"example.com","parent_id":null,"name":"","content":"ns1.dnsimple-edge.com","ttl":3600,"priority":null,"type":"NS","regions":["global"],"system_record":true},
		{"id":3,"zone_id":"example.com","parent_id":null,"name":"WWW","content":"192.0.2.1","ttl":600,"priority":null,"type":"A","regions":["global"],"system_record":false},
		{"id":4,"zone_id":"example.com","parent_id":null,"name":"","content":"mx.example.net","ttl":600,"priority":10,"type":"MX","regions":["global"],"system_record":false}
	],"pagination":{"current_page":1,"per_page":100,"total_entries":11,"total_pages":2}}`
	page2 = `{"data":[
		{"id":5,"name":"_sip._tcp","content":"5 5060 sip.example.net.","ttl":300,"priority":20,"type":"SRV"},
		{"id":6,"name":"","content":"v=spf1 include:example.net ~all","ttl":300,"priority":null,"type":"TXT"},
		{"id":7,"name":"quoted","content":"\"part one\" \"part two\"","ttl":300,"priority":null,"type":"TXT"},
		{"id":8,"name":"","content":"target.example.net","ttl":300,"priority":null,"type":"ALIAS"},
		{"id":9,"name":"sub","content":"target.example.net","ttl":300,"priority":null,"type":"ALIAS"},
		{"id":10,"name":"blog","content":"Host.Example.net","ttl":300,"priority":null,"type":"CNAME"},
		{"id":11,"name":"","content":"0 issue \"ca.example.net\"","ttl":300,"priority":null,"type":"caa"}
	],"pagination":{"current_page":2,"per_page":100,"total_entries":11,"total_pages":2}}`
)

func TestRecords(t *testing.T) {
	c, s := client(t, map[string]reply{
		api + "zones/example.com/records?page=1&per_page=100": {http.StatusOK, page1},
		api + "zones/example.com/records?page=2&per_page=100": {http.StatusOK, page2},
	})

	got, err := c.Records(t.Context(), "example.com")
	if err != nil {
		t.Fatal(err)
	}

	want := []dnszone.Record{
		{Name: "example.com.", Type: "SOA", TTL: 3600, Data: "ns1.dnsimple-edge.com. admin.dnsimple.com. 1458642070 86400 7200 604800 300"},
		{Name: "example.com.", Type: dnszone.TypeNS, TTL: 3600, Data: "ns1.dnsimple-edge.com."},
		{Name: "www.example.com.", Type: dnszone.TypeA, TTL: 600, Data: "192.0.2.1"},
		{Name: "example.com.", Type: dnszone.TypeMX, TTL: 600, Data: "10 mx.example.net."},
		{Name: "_sip._tcp.example.com.", Type: dnszone.TypeSRV, TTL: 300, Data: "20 5 5060 sip.example.net."},
		{Name: "example.com.", Type: dnszone.TypeTXT, TTL: 300, Data: `"v=spf1 include:example.net ~all"`},
		{Name: "quoted.example.com.", Type: dnszone.TypeTXT, TTL: 300, Data: `"part one" "part two"`},
		{Name: "example.com.", Type: dnszone.TypeAPEXCNAME, TTL: 300, Data: "target.example.net."},
		{Name: "sub.example.com.", Type: "ALIAS", TTL: 300, Data: "target.example.net."},
		{Name: "blog.example.com.", Type: dnszone.TypeCNAME, TTL: 300, Data: "Host.Example.net."},
		{Name: "example.com.", Type: dnszone.TypeCAA, TTL: 300, Data: `0 issue "ca.example.net"`},
	}

	if !reflect.DeepEqual(got, want) {
		t.Errorf("got\n%v\nwant\n%v", got, want)
	}

	if len(s.asked) != 2 {
		t.Errorf("asked %v", s.asked)
	}
}

func TestRecordsTXT(t *testing.T) {
	for content, want := range map[string]string{
		`plain text`:                             `"plain text"`,
		`"quoted"`:                               `"quoted"`,
		`"a" "b"`:                                `"a" "b"`,
		`"unterminated`:                          `"\"unterminated"`,
		`say "hi"`:                               `"say \"hi\""`,
		``:                                       `""`,
		strings.Repeat("x", 300):                 `"` + strings.Repeat("x", 255) + `" "` + strings.Repeat("x", 45) + `"`,
		`"` + strings.Repeat("x", 300) + `"`:     `"` + strings.Repeat("x", 255) + `" "` + strings.Repeat("x", 45) + `"`,
		`"a" "` + strings.Repeat("y", 299) + `"`: `"a` + strings.Repeat("y", 254) + `" "` + strings.Repeat("y", 45) + `"`,
		`"` + strings.Repeat("x", 299) + `\"\065\\"`:  `"` + strings.Repeat("x", 255) + `" "` + strings.Repeat("x", 44) + `\"A\\"`,
		`"` + strings.Repeat("x", 300) + `" tail`:     `"\"` + strings.Repeat("x", 254) + `" "` + strings.Repeat("x", 46) + `\" tail"`,
		`"` + strings.Repeat("x", 300) + `"x`:         `"\"` + strings.Repeat("x", 254) + `" "` + strings.Repeat("x", 46) + `\"x"`,
		`"` + strings.Repeat("x", 300):                `"\"` + strings.Repeat("x", 254) + `" "` + strings.Repeat("x", 46) + `"`,
		`"` + strings.Repeat("x", 300) + `\999"`:      `"\"` + strings.Repeat("x", 254) + `" "` + strings.Repeat("x", 46) + `\\999\""`,
		`"` + strings.Repeat("x", 300) + `\`:          `"\"` + strings.Repeat("x", 254) + `" "` + strings.Repeat("x", 46) + `\\"`,
		"\"" + strings.Repeat("x", 300) + "\"\t\"b\"": `"` + strings.Repeat("x", 255) + `" "` + strings.Repeat("x", 45) + `b"`,
	} {
		body := `{"data":[{"id":1,"name":"","content":` + quoteJSON(content) + `,"ttl":300,"type":"TXT"}],"pagination":{"current_page":1,"total_pages":1}}`
		c, _ := client(t, map[string]reply{api + "zones/example.com/records?page=1&per_page=100": {http.StatusOK, body}})

		got, err := c.Records(t.Context(), "example.com")
		if err != nil {
			t.Fatal(err)
		}

		if len(got) != 1 || got[0].Data != want {
			t.Errorf("content %q: got %v; want %s", content, got, want)
		}
	}
}

func quoteJSON(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}

	return string(b)
}

func TestRecordsInvalid(t *testing.T) {
	for name, record := range map[string]string{
		"MX without priority":   `{"id":1,"name":"","content":"mx.example.net","ttl":300,"priority":null,"type":"MX"}`,
		"MX priority too large": `{"id":1,"name":"","content":"mx.example.net","ttl":300,"priority":70000,"type":"MX"}`,
		"negative priority":     `{"id":1,"name":"","content":"mx.example.net","ttl":300,"priority":-1,"type":"MX"}`,
		"MX with two fields":    `{"id":1,"name":"","content":"mx example.net","ttl":300,"priority":10,"type":"MX"}`,
		"SRV with two fields":   `{"id":1,"name":"_sip._tcp","content":"5 sip.example.net","ttl":300,"priority":10,"type":"SRV"}`,
		"negative TTL":          `{"id":1,"name":"","content":"192.0.2.1","ttl":-1,"type":"A"}`,
		"TTL too large":         `{"id":1,"name":"","content":"192.0.2.1","ttl":4294967296,"type":"A"}`,
		"no type":               `{"id":1,"name":"","content":"192.0.2.1","ttl":300,"type":""}`,
		"empty CNAME":           `{"id":1,"name":"www","content":"","ttl":300,"type":"CNAME"}`,
		"CNAME with a space":    `{"id":1,"name":"www","content":"a b","ttl":300,"type":"CNAME"}`,
		"short SOA":             `{"id":1,"name":"","content":"ns1.example.net admin.example.net 1","ttl":300,"type":"SOA"}`,
		"SOA without a name":    `{"id":1,"name":"","content":"","ttl":300,"type":"SOA"}`,
		"invalid name":          `{"id":1,"name":"\u00e9\u0301\u200d","content":"192.0.2.1","ttl":300,"type":"A"}`,
	} {
		t.Run(name, func(t *testing.T) {
			body := `{"data":[` + record + `],"pagination":{"current_page":1,"total_pages":1}}`
			c, _ := client(t, map[string]reply{api + "zones/example.com/records?page=1&per_page=100": {http.StatusOK, body}})

			got, err := c.Records(t.Context(), "example.com")
			if !errors.Is(err, provider.ErrAPI) || got != nil {
				t.Fatalf("got %v, %v; want ErrAPI", got, err)
			}
		})
	}
}

func TestRecordsErrors(t *testing.T) {
	tests := []struct {
		name    string
		replies map[string]reply
		err     error
		asked   int
	}{
		{
			name:    "zone not in the account",
			replies: map[string]reply{api + "zones/example.com/records?page=1&per_page=100": {http.StatusNotFound, `{"message":"Zone not found"}`}},
			err:     provider.ErrZoneNotFound, asked: 1,
		},
		{
			name:    "token refused",
			replies: map[string]reply{api + "zones/example.com/records?page=1&per_page=100": {http.StatusUnauthorized, `{}`}},
			err:     provider.ErrUnauthorized, asked: 1,
		},
		{
			name:    "too many pages",
			replies: map[string]reply{api + "zones/example.com/records?page=1&per_page=100": {http.StatusOK, `{"data":[],"pagination":{"current_page":1,"total_pages":101}}`}},
			err:     provider.ErrAPI, asked: 1,
		},
		{
			name:    "no data",
			replies: map[string]reply{api + "zones/example.com/records?page=1&per_page=100": {http.StatusOK, `{"pagination":{"current_page":1,"total_pages":1}}`}},
			err:     provider.ErrAPI, asked: 1,
		},
		{
			name:    "null data",
			replies: map[string]reply{api + "zones/example.com/records?page=1&per_page=100": {http.StatusOK, `{"data":null,"pagination":{"current_page":1,"total_pages":1}}`}},
			err:     provider.ErrAPI, asked: 1,
		},
		{
			name:    "no pagination",
			replies: map[string]reply{api + "zones/example.com/records?page=1&per_page=100": {http.StatusOK, `{"data":[]}`}},
			err:     provider.ErrAPI, asked: 1,
		},
		{
			name:    "null answer",
			replies: map[string]reply{api + "zones/example.com/records?page=1&per_page=100": {http.StatusOK, `null`}},
			err:     provider.ErrAPI, asked: 1,
		},
		{
			name:    "no pages",
			replies: map[string]reply{api + "zones/example.com/records?page=1&per_page=100": {http.StatusOK, `{"data":[],"pagination":{"current_page":1,"total_pages":0}}`}},
			err:     provider.ErrAPI, asked: 1,
		},
		{
			name:    "another page",
			replies: map[string]reply{api + "zones/example.com/records?page=1&per_page=100": {http.StatusOK, `{"data":[],"pagination":{"current_page":2,"total_pages":2}}`}},
			err:     provider.ErrAPI, asked: 1,
		},
		{
			name: "pages shrink",
			replies: map[string]reply{
				api + "zones/example.com/records?page=1&per_page=100": {http.StatusOK, `{"data":[],"pagination":{"current_page":1,"total_pages":3}}`},
				api + "zones/example.com/records?page=2&per_page=100": {http.StatusOK, `{"data":[],"pagination":{"current_page":2,"total_pages":1}}`},
			},
			err: provider.ErrAPI, asked: 2,
		},
		{
			name: "second page fails",
			replies: map[string]reply{
				api + "zones/example.com/records?page=1&per_page=100": {http.StatusOK, page1},
				api + "zones/example.com/records?page=2&per_page=100": {http.StatusServiceUnavailable, ``},
			},
			err: provider.ErrAPI, asked: 2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, s := client(t, tt.replies)

			got, err := c.Records(t.Context(), "example.com")
			if !errors.Is(err, tt.err) || got != nil {
				t.Fatalf("got %v, %v; want %v", got, err, tt.err)
			}

			if !strings.HasPrefix(err.Error(), "dnsimple: ") {
				t.Errorf("error %q does not start with the package name", err)
			}

			if len(s.asked) != tt.asked {
				t.Errorf("asked %v; want %d requests", s.asked, tt.asked)
			}
		})
	}
}

func TestRecordsHundredPages(t *testing.T) {
	replies := map[string]reply{}
	for page := 1; page <= 100; page++ {
		replies[api+"zones/example.com/records?page="+strconv.Itoa(page)+"&per_page=100"] = reply{
			http.StatusOK,
			`{"data":[{"id":` + strconv.Itoa(page) + `,"name":"","content":"192.0.2.1","ttl":300,"type":"A"}],"pagination":{"current_page":` + strconv.Itoa(page) + `,"total_pages":100}}`,
		}
	}

	c, s := client(t, replies)

	got, err := c.Records(t.Context(), "example.com")
	if err != nil || len(got) != 100 || len(s.asked) != 100 {
		t.Fatalf("got %d records, %v, after %d requests", len(got), err, len(s.asked))
	}
}

func TestNewHTTPClient(t *testing.T) {
	c := dnsimple.NewHTTPClient()

	if c.CheckRedirect == nil || c.CheckRedirect(&http.Request{}, nil) == nil {
		t.Error("the client follows redirects")
	}

	if c.Timeout <= 0 {
		t.Error("the client has no timeout")
	}
}

func TestRedirectRefused(t *testing.T) {
	c, _ := client(t, map[string]reply{api + "zones/example.com": {http.StatusFound, ``}})

	if err := c.CheckZone(t.Context(), "example.com"); !errors.Is(err, provider.ErrAPI) {
		t.Fatalf("got %v; want ErrAPI", err)
	}
}
