package domainchief_test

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
	"go.seamlessconnect.org/seamless/provider/domainchief"
)

const (
	token = "test-token"
	api   = "https://domain.chief.app/api/v1/domains/"
	list  = api + "example.org/dns/records?page=1&per_page=100"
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

func client(t *testing.T, replies map[string]reply) (*domainchief.Client, *server) {
	t.Helper()

	s := &server{t: t, replies: replies}

	return &domainchief.Client{HTTP: s, Token: token}, s
}

// page returns a page of records as the API lists them.
func page(n, last int, records ...string) string {
	return `{"data":[` + strings.Join(records, ",") + `],"links":{},"meta":{"current_page":` +
		strconv.Itoa(n) + `,"last_page":` + strconv.Itoa(last) + `,"per_page":100}}`
}

// record returns a record as the API returns it.
func record(typ, name, content string, prio int) string {
	return `{"id":"01test","type":"` + typ + `","name":` + quoteJSON(name) + `,"content":` + quoteJSON(content) +
		`,"value":"","ttl":300,"prio":` + strconv.Itoa(prio) + `,"comment":null,"sync_error":null,"sync_error_at":null,"metadata":{}}`
}

func quoteJSON(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}

	return string(b)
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
	p := domainchief.Provider()
	if p.ID != "domainchief" || p.Name != "Domain Chief" {
		t.Errorf("got %+v", p)
	}

	for _, servers := range [][]string{
		{"ns.domainchief.app.", "ns.domainchief.eu."},
		{"ns.domainchief.net.", "ns.domainchief.nl."},
	} {
		r, err := provider.NewRegistry(nsResolver(servers), p)
		if err != nil {
			t.Fatal(err)
		}

		claim, err := r.Discover(t.Context(), "example.org")
		if err != nil || claim.Provider.ID != "domainchief" {
			t.Errorf("%v: got %+v, %v", servers, claim, err)
		}
	}

	r, err := provider.NewRegistry(nsResolver{"ns.domainchief.app.", "ns1.example.net."}, p)
	if err != nil {
		t.Fatal(err)
	}

	if claim, err := r.Discover(t.Context(), "example.org"); !errors.Is(err, provider.ErrNoClaim) {
		t.Errorf("mixed name servers: got %+v, %v; want ErrNoClaim", claim, err)
	}
}

func TestRecords(t *testing.T) {
	c, s := client(t, map[string]reply{
		list: {http.StatusOK, page(1, 2,
			`{"id":"01soa","type":"SOA","name":"","content":"ns.domainchief.app. hostmaster.example.org. 1 2 3 4 5","ttl":3600,"prio":0}`,
			record("NS", "", "ns.domainchief.app", 0),
			record("A", "www", "192.0.2.1", 0),
			record("AAAA", "www", "2001:db8::1", 0),
			record("MX", "", "mx.example.net", 10),
			record("MX", "nomail", ".", 0),
			record("SRV", "_sip._tcp", "20 5060 sip.example.net.", 10),
			record("SRV", "_xmpp._tcp", "5 5222 xmpp", 0),
			record("SRV", "_none._tcp", "0 0 .", 0),
		)},
		api + "example.org/dns/records?page=2&per_page=100": {http.StatusOK, page(2, 2,
			record("TXT", "", `"v=spf1 include:example.net -all"`, 0),
			record("TXT", "split", `"part one" "part two"`, 0),
			record("TXT", "quote", `"key=\034value\034"`, 0),
			record("ALIAS", "", "target.example.net", 0),
			record("ALIAS", "sub", "target.example.net.", 0),
			record("CNAME", "blog", "Host.Example.net", 0),
			record("cname", "docs", "docs.example.net.", 0),
			record("PTR", "1", "host.example.net", 0),
			record("CAA", "", `0 issue "ca.example.net"`, 0),
			record("TLSA", "_443._tcp.www", "3 1 1 abcdef", 0),
		)},
	})

	got, err := c.Records(t.Context(), "Example.ORG.")
	if err != nil {
		t.Fatal(err)
	}

	want := []dnszone.Record{
		{Name: "example.org.", Type: dnszone.TypeNS, TTL: 300, Data: "ns.domainchief.app."},
		{Name: "www.example.org.", Type: dnszone.TypeA, TTL: 300, Data: "192.0.2.1"},
		{Name: "www.example.org.", Type: dnszone.TypeAAAA, TTL: 300, Data: "2001:db8::1"},
		{Name: "example.org.", Type: dnszone.TypeMX, TTL: 300, Data: "10 mx.example.net."},
		{Name: "nomail.example.org.", Type: dnszone.TypeMX, TTL: 300, Data: "0 ."},
		{Name: "_sip._tcp.example.org.", Type: dnszone.TypeSRV, TTL: 300, Data: "10 20 5060 sip.example.net."},
		{Name: "_xmpp._tcp.example.org.", Type: dnszone.TypeSRV, TTL: 300, Data: "0 5 5222 xmpp.example.org."},
		{Name: "_none._tcp.example.org.", Type: dnszone.TypeSRV, TTL: 300, Data: "0 0 0 ."},
		{Name: "example.org.", Type: dnszone.TypeTXT, TTL: 300, Data: `"v=spf1 include:example.net -all"`},
		{Name: "split.example.org.", Type: dnszone.TypeTXT, TTL: 300, Data: `"part one" "part two"`},
		{Name: "quote.example.org.", Type: dnszone.TypeTXT, TTL: 300, Data: `"key=\"value\""`},
		{Name: "example.org.", Type: dnszone.TypeAPEXCNAME, TTL: 300, Data: "target.example.net."},
		{Name: "sub.example.org.", Type: "ALIAS", TTL: 300, Data: "target.example.net."},
		{Name: "blog.example.org.", Type: dnszone.TypeCNAME, TTL: 300, Data: "Host.Example.net."},
		{Name: "docs.example.org.", Type: dnszone.TypeCNAME, TTL: 300, Data: "docs.example.net."},
		{Name: "1.example.org.", Type: "PTR", TTL: 300, Data: "host.example.net."},
		{Name: "example.org.", Type: dnszone.TypeCAA, TTL: 300, Data: `0 issue "ca.example.net"`},
		{Name: "_443._tcp.www.example.org.", Type: "TLSA", TTL: 300, Data: "3 1 1 abcdef"},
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
		`"a\"b"`:                                 `"a\"b"`,
		`"a\034b"`:                               `"a\"b"`,
		`"\065"`:                                 `"A"`,
		`"unterminated`:                          `"\"unterminated"`,
		``:                                       `""`,
		`""`:                                     `""`,
		`"` + strings.Repeat("x", 300) + `"`:     `"` + strings.Repeat("x", 255) + `" "` + strings.Repeat("x", 45) + `"`,
		`"` + strings.Repeat("x", 299) + `\034"`: `"` + strings.Repeat("x", 255) + `" "` + strings.Repeat("x", 44) + `\""`,
		`"` + strings.Repeat("x", 300) + `" tail`:        `"\"` + strings.Repeat("x", 254) + `" "` + strings.Repeat("x", 46) + `\" tail"`,
		`"` + strings.Repeat("x", 300) + `\`:             `"\"` + strings.Repeat("x", 254) + `" "` + strings.Repeat("x", 46) + `\\"`,
		`"` + strings.Repeat("x", 300) + `\999"`:         `"\"` + strings.Repeat("x", 254) + `" "` + strings.Repeat("x", 46) + `\\999\""`,
		`"` + strings.Repeat("x", 300) + `\/12"`:         `"` + strings.Repeat("x", 255) + `" "` + strings.Repeat("x", 45) + `/12"`,
		"\"" + strings.Repeat("x", 300) + "\"\t\"b\"":    `"` + strings.Repeat("x", 255) + `" "` + strings.Repeat("x", 45) + `" "b"`,
		`"` + strings.Repeat("x", 300) + `" "mode=demo"`: `"` + strings.Repeat("x", 255) + `" "` + strings.Repeat("x", 45) + `" "mode=demo"`,
		`"a" "` + strings.Repeat("y", 300) + `"`:         `"a" "` + strings.Repeat("y", 255) + `" "` + strings.Repeat("y", 45) + `"`,
		`"a"b`:                                           `"\"a\"b"`,
		`  `:                                             `"  "`,
	} {
		c, _ := client(t, map[string]reply{list: {http.StatusOK, page(1, 1, record("TXT", "", content, 0))}})

		got, err := c.Records(t.Context(), "example.org")
		if err != nil {
			t.Fatal(err)
		}

		if len(got) != 1 || got[0].Data != want {
			t.Errorf("content %q: got %v; want %s", content, got, want)
		}
	}
}

func TestRecordsInvalid(t *testing.T) {
	for name, r := range map[string]string{
		"MX priority too large":  `{"id":"1","type":"MX","name":"","content":"mx.example.net","ttl":300,"prio":70000}`,
		"negative priority":      `{"id":"1","type":"MX","name":"","content":"mx.example.net","ttl":300,"prio":-1}`,
		"SRV priority too large": `{"id":"1","type":"SRV","name":"_sip._tcp","content":"5 5060 sip.example.net.","ttl":300,"prio":65536}`,
		"empty MX":               `{"id":"1","type":"MX","name":"","content":"","ttl":300,"prio":10}`,
		"MX with two fields":     `{"id":"1","type":"MX","name":"","content":"mx example.net","ttl":300,"prio":10}`,
		"SRV with two fields":    `{"id":"1","type":"SRV","name":"_sip._tcp","content":"5 sip.example.net.","ttl":300,"prio":10}`,
		"negative TTL":           `{"id":"1","type":"A","name":"","content":"192.0.2.1","ttl":-1,"prio":0}`,
		"TTL too large":          `{"id":"1","type":"A","name":"","content":"192.0.2.1","ttl":4294967296,"prio":0}`,
		"no type":                `{"id":"1","type":"","name":"","content":"192.0.2.1","ttl":300,"prio":0}`,
		"empty CNAME":            `{"id":"1","type":"CNAME","name":"www","content":"","ttl":300,"prio":0}`,
		"CNAME to the root":      `{"id":"1","type":"CNAME","name":"www","content":".","ttl":300,"prio":0}`,
		"CNAME with a space":     `{"id":"1","type":"CNAME","name":"www","content":"a b","ttl":300,"prio":0}`,
		"invalid name":           `{"id":"1","type":"A","name":"\u00e9\u0301\u200d","content":"192.0.2.1","ttl":300,"prio":0}`,
		"numeric ID":             `{"id":1,"type":"A","name":"","content":"192.0.2.1","ttl":300,"prio":0}`,
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := client(t, map[string]reply{list: {http.StatusOK, page(1, 1, r)}})

			got, err := c.Records(t.Context(), "example.org")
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
		text    string
		asked   int
	}{
		{
			name:    "domain not in the team",
			replies: map[string]reply{list: {http.StatusNotFound, `{"message":"Not found."}`}},
			err:     provider.ErrZoneNotFound, asked: 1,
		},
		{
			name:    "no hosted DNS",
			replies: map[string]reply{list: {http.StatusConflict, `{"message":"This domain does not use hosted DNS."}`}},
			err:     provider.ErrZoneNotFound, text: "hosted DNS", asked: 1,
		},
		{
			name:    "token refused",
			replies: map[string]reply{list: {http.StatusUnauthorized, `{"message":"Unauthenticated."}`}},
			err:     provider.ErrUnauthorized, asked: 1,
		},
		{
			name:    "scope missing",
			replies: map[string]reply{list: {http.StatusForbidden, `{"message":"Invalid scope(s) provided."}`}},
			err:     provider.ErrUnauthorized, text: "status 403", asked: 1,
		},
		{
			name:    "firewall",
			replies: map[string]reply{list: {http.StatusForbidden, `<html>blocked</html>`}},
			err:     provider.ErrAPI, text: "status 403", asked: 1,
		},
		{
			name:    "rate limited",
			replies: map[string]reply{list: {http.StatusTooManyRequests, `{"message":"Too Many Attempts."}`}},
			err:     provider.ErrRateLimited, asked: 1,
		},
		{
			name:    "validation",
			replies: map[string]reply{list: {http.StatusUnprocessableEntity, `{"message":"The per page field must not be greater than 100."}`}},
			err:     provider.ErrAPI, text: `status 422: "The per page field`, asked: 1,
		},
		{
			name:    "long message",
			replies: map[string]reply{list: {http.StatusInternalServerError, `{"message":"` + strings.Repeat("m", 300) + `"}`}},
			err:     provider.ErrAPI, text: strings.Repeat("m", 200) + `..."`, asked: 1,
		},
		{
			name:    "server error",
			replies: map[string]reply{list: {http.StatusInternalServerError, `oops`}},
			err:     provider.ErrAPI, text: "status 500", asked: 1,
		},
		{
			name:    "too many pages",
			replies: map[string]reply{list: {http.StatusOK, page(1, 101)}},
			err:     provider.ErrAPI, asked: 1,
		},
		{
			name:    "no data",
			replies: map[string]reply{list: {http.StatusOK, `{"meta":{"current_page":1,"last_page":1}}`}},
			err:     provider.ErrAPI, asked: 1,
		},
		{
			name:    "null data",
			replies: map[string]reply{list: {http.StatusOK, `{"data":null,"meta":{"current_page":1,"last_page":1}}`}},
			err:     provider.ErrAPI, asked: 1,
		},
		{
			name:    "no meta",
			replies: map[string]reply{list: {http.StatusOK, `{"data":[]}`}},
			err:     provider.ErrAPI, asked: 1,
		},
		{
			name:    "null answer",
			replies: map[string]reply{list: {http.StatusOK, `null`}},
			err:     provider.ErrAPI, asked: 1,
		},
		{
			name:    "not JSON",
			replies: map[string]reply{list: {http.StatusOK, `oops`}},
			err:     provider.ErrAPI, asked: 1,
		},
		{
			name:    "no pages",
			replies: map[string]reply{list: {http.StatusOK, page(1, 0)}},
			err:     provider.ErrAPI, asked: 1,
		},
		{
			name:    "another page",
			replies: map[string]reply{list: {http.StatusOK, page(2, 2)}},
			err:     provider.ErrAPI, asked: 1,
		},
		{
			name: "pages shrink",
			replies: map[string]reply{
				list: {http.StatusOK, page(1, 3)},
				api + "example.org/dns/records?page=2&per_page=100": {http.StatusOK, page(2, 1)},
			},
			err: provider.ErrAPI, asked: 2,
		},
		{
			name: "second page fails",
			replies: map[string]reply{
				list: {http.StatusOK, page(1, 2, record("A", "", "192.0.2.1", 0))},
				api + "example.org/dns/records?page=2&per_page=100": {http.StatusServiceUnavailable, ``},
			},
			err: provider.ErrAPI, asked: 2,
		},
		{
			name:    "unreachable",
			replies: map[string]reply{},
			err:     provider.ErrAPI, asked: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, s := client(t, tt.replies)

			got, err := c.Records(t.Context(), "example.org")
			if !errors.Is(err, tt.err) || got != nil {
				t.Fatalf("got %v, %v; want %v", got, err, tt.err)
			}

			if !strings.HasPrefix(err.Error(), "domainchief: ") || !strings.Contains(err.Error(), tt.text) {
				t.Errorf("error %q; want the package name and %q", err, tt.text)
			}

			for _, other := range []error{provider.ErrZoneNotFound, provider.ErrUnauthorized, provider.ErrRateLimited} {
				if !errors.Is(tt.err, other) && errors.Is(err, other) {
					t.Errorf("error %q is also %v", err, other)
				}
			}

			if len(s.asked) != tt.asked {
				t.Errorf("asked %v; want %d requests", s.asked, tt.asked)
			}
		})
	}
}

func TestRecordsHundredPages(t *testing.T) {
	replies := map[string]reply{}
	for n := 1; n <= 100; n++ {
		replies[api+"example.org/dns/records?page="+strconv.Itoa(n)+"&per_page=100"] = reply{
			http.StatusOK, page(n, 100, record("A", "", "192.0.2.1", 0)),
		}
	}

	c, s := client(t, replies)

	got, err := c.Records(t.Context(), "example.org")
	if err != nil || len(got) != 100 || len(s.asked) != 100 {
		t.Fatalf("got %d records, %v, after %d requests", len(got), err, len(s.asked))
	}
}

func TestRecordsTestDomain(t *testing.T) {
	c, s := client(t, map[string]reply{
		api + "sc-domainchief-test1.example/dns/records?page=1&per_page=100": {http.StatusOK, page(1, 1, record("A", "", "192.0.2.1", 0))},
	})

	got, err := c.Records(t.Context(), "sc-domainchief-test1.example")
	if err != nil || len(got) != 1 || got[0].Name != "sc-domainchief-test1.example." {
		t.Fatalf("got %v, %v after %v", got, err, s.asked)
	}
}

func TestClientConfig(t *testing.T) {
	for name, c := range map[string]*domainchief.Client{
		"no HTTP client": {Token: token},
		"no token":       {HTTP: &server{t: t}},
	} {
		if got, err := c.Records(t.Context(), "example.org"); !errors.Is(err, provider.ErrInvalidInput) || got != nil {
			t.Errorf("%s: got %v, %v; want ErrInvalidInput", name, got, err)
		}
	}

	c, s := client(t, nil)
	if got, err := c.Records(t.Context(), "not a domain"); !errors.Is(err, provider.ErrInvalidInput) || got != nil {
		t.Errorf("invalid zone: got %v, %v; want ErrInvalidInput", got, err)
	}

	if s.asked != nil {
		t.Errorf("asked %v; want no requests", s.asked)
	}
}

func TestNewHTTPClient(t *testing.T) {
	c := domainchief.NewHTTPClient()

	if c.CheckRedirect == nil || c.CheckRedirect(&http.Request{}, nil) == nil {
		t.Error("the client follows redirects")
	}

	if c.Timeout <= 0 {
		t.Error("the client has no timeout")
	}
}

func TestAnswerTooLarge(t *testing.T) {
	c, _ := client(t, map[string]reply{list: {http.StatusOK, page(1, 1, record("TXT", "", strings.Repeat("x", 1<<20), 0))}})

	if got, err := c.Records(t.Context(), "example.org"); !errors.Is(err, provider.ErrAPI) || got != nil || !strings.Contains(err.Error(), "answer over") {
		t.Fatalf("got %v, %v; want ErrAPI for the size", got, err)
	}
}
