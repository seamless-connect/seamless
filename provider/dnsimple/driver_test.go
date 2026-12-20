package dnsimple_test

import (
	"errors"
	"io"
	"maps"
	"net/http"
	"strings"
	"testing"

	"go.seamlessconnect.org/seamless/dc/dnszone"
	"go.seamlessconnect.org/seamless/provider"
	"go.seamlessconnect.org/seamless/provider/dnsimple"
)

// sandbox answers as DNSimple's sandbox API does, by method and URL. A
// request that is not in the map fails as an unreachable host does.
type sandbox map[string]reply

func (s sandbox) Do(req *http.Request) (*http.Response, error) {
	r, ok := s[req.Method+" "+req.URL.String()]
	if !ok {
		return nil, errors.New("connection refused")
	}

	return &http.Response{StatusCode: r.status, Body: io.NopCloser(strings.NewReader(r.body)), Request: req}, nil
}

func TestDriver(t *testing.T) {
	const api = "https://api.sandbox.dnsimple.com/v2/"

	ok := sandbox{
		"POST " + api + "oauth/access_token":    {200, `{"access_token":"granted","token_type":"bearer","account_id":1010}`},
		"GET " + api + "1010/zones/example.org": {200, `{"data":{"name":"example.org","active":true,"secondary":false}}`},
		"GET " + api + "1010/zones/example.org/records?page=1&per_page=100": {200, `{"data":[
			{"name":"","content":"192.0.2.1","ttl":600,"type":"A"}
		],"pagination":{"current_page":1,"per_page":100,"total_entries":1,"total_pages":1}}`},
	}

	o := &dnsimple.OAuth{HTTP: ok, ClientID: "id", ClientSecret: "secret", RedirectURL: redirectURL, Sandbox: true}
	d := &dnsimple.Driver{OAuth: o}

	if p := d.Provider(); p.ID != "dnsimple" || p.Name != "DNSimple" {
		t.Errorf("Provider %+v", p)
	}

	if d.RedirectURL() != redirectURL {
		t.Errorf("RedirectURL %q", d.RedirectURL())
	}

	if u, err := d.AuthorizeURL("st", "verifier", "example.org"); err != nil || !strings.HasPrefix(u, "https://app.sandbox.dnsimple.com/oauth/authorize?") || !strings.Contains(u, "state=st") {
		t.Errorf("AuthorizeURL = %q, %v", u, err)
	}

	zone, err := d.Zone(t.Context(), "code", "st", "verifier", "example.org")
	if err != nil || len(zone) != 1 || zone[0] != (dnszone.Record{Name: "example.org.", Type: dnszone.TypeA, TTL: 600, Data: "192.0.2.1"}) {
		t.Errorf("Zone = %v, %v", zone, err)
	}

	for name, tt := range map[string]struct {
		change func(s sandbox)
		want   error
	}{
		"code refused":   {func(s sandbox) { s["POST "+api+"oauth/access_token"] = reply{400, `{"error":"invalid_grant"}`} }, provider.ErrUnauthorized},
		"zone elsewhere": {func(s sandbox) { s["GET "+api+"1010/zones/example.org"] = reply{404, `{"message":"not found"}`} }, provider.ErrZoneNotFound},
		"records fail":   {func(s sandbox) { delete(s, "GET "+api+"1010/zones/example.org/records?page=1&per_page=100") }, provider.ErrAPI},
	} {
		s := maps.Clone(ok)
		tt.change(s)
		o.HTTP = s

		if _, err := d.Zone(t.Context(), "code", "st", "verifier", "example.org"); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v; want %v", name, err, tt.want)
		}
	}
}
