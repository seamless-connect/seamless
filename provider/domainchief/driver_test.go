package domainchief_test

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"go.seamlessconnect.org/seamless/dc/dnszone"
	"go.seamlessconnect.org/seamless/provider"
	"go.seamlessconnect.org/seamless/provider/domainchief"
)

// chief answers as Account Chief and the Domain Chief API do, by method
// and URL. A token request with another code verifier is refused, as
// Account Chief refuses it. A request that is not in the map fails as an
// unreachable host does.
type chief map[string]reply

func (c chief) Do(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodPost && !hasVerifier(req) {
		return &http.Response{StatusCode: http.StatusBadRequest, Body: io.NopCloser(strings.NewReader(`{"error":"invalid_grant"}`)), Request: req}, nil
	}

	r, ok := c[req.Method+" "+req.URL.String()]
	if !ok {
		return nil, errors.New("connection refused")
	}

	return &http.Response{StatusCode: r.status, Body: io.NopCloser(strings.NewReader(r.body)), Request: req}, nil
}

// hasVerifier reports whether the form req posts has the code verifier.
func hasVerifier(req *http.Request) bool {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return false
	}

	form, err := url.ParseQuery(string(body))

	return err == nil && form.Get("code_verifier") == verifier
}

func TestDriver(t *testing.T) {
	ok := chief{
		"POST " + tokenURL: {200, `{"access_token":"granted","token_type":"Bearer","expires_in":3600,"scope":"domainchief:dns:read","authorization_details":[{"type":"domainchief:domain","identifier":"example.org"}]}`},
		"GET " + list:      {200, page(1, 1, record("A", "", "192.0.2.1", 0))},
	}

	o := &domainchief.OAuth{HTTP: ok, ClientID: "id", ClientSecret: "secret", RedirectURL: redirectURL}
	d := &domainchief.Driver{OAuth: o}

	if p := d.Provider(); p.ID != "domainchief" || p.Name != "Domain Chief" {
		t.Errorf("Provider %+v", p)
	}

	if d.RedirectURL() != redirectURL {
		t.Errorf("RedirectURL %q", d.RedirectURL())
	}

	other := strings.Repeat("v", 43)
	sum := sha256.Sum256([]byte(other))
	challenge := "code_challenge=" + base64.RawURLEncoding.EncodeToString(sum[:])

	if u, err := d.AuthorizeURL("st", other, "example.net"); err != nil || !strings.HasPrefix(u, "https://account.chief.app/login/oauth/authorize?") ||
		!strings.Contains(u, "state=st") || !strings.Contains(u, challenge) || !strings.Contains(u, "%22identifier%22%3A%22example.net%22") {
		t.Errorf("AuthorizeURL = %q, %v; want the challenge of the verifier", u, err)
	}

	zone, err := d.Zone(t.Context(), "code", "st", verifier, "example.org")
	if err != nil || len(zone) != 1 || zone[0] != (dnszone.Record{Name: "example.org.", Type: dnszone.TypeA, TTL: 300, Data: "192.0.2.1"}) {
		t.Errorf("Zone = %v, %v", zone, err)
	}

	// The token must be for the zone asked for: one for example.org does
	// not read example.net.
	if _, err := d.Zone(t.Context(), "code", "st", verifier, "example.net"); !errors.Is(err, provider.ErrAPI) || !strings.Contains(err.Error(), "token not limited to example.net") {
		t.Errorf("token for another zone: %v; want ErrAPI", err)
	}

	if _, err := d.Zone(t.Context(), "code", "st", other, "example.org"); !errors.Is(err, provider.ErrUnauthorized) {
		t.Errorf("another verifier: %v; want ErrUnauthorized", err)
	}

	for name, tt := range map[string]struct {
		change func(c chief)
		want   error
	}{
		"code refused":   {func(c chief) { c["POST "+tokenURL] = reply{400, `{"error":"invalid_grant"}`} }, provider.ErrUnauthorized},
		"zone elsewhere": {func(c chief) { c["GET "+list] = reply{404, `{"message":"Not found."}`} }, provider.ErrZoneNotFound},
		"not hosted":     {func(c chief) { c["GET "+list] = reply{409, `{"message":"This domain does not use hosted DNS."}`} }, provider.ErrZoneNotFound},
		"other domain": {func(c chief) {
			c["POST "+tokenURL] = reply{200, `{"access_token":"granted","token_type":"Bearer","authorization_details":[{"type":"domainchief:domain","identifier":"example.net"}]}`}
		}, provider.ErrAPI},
		"records fail": {func(c chief) { delete(c, "GET "+list) }, provider.ErrAPI},
	} {
		c := maps.Clone(ok)
		tt.change(c)
		o.HTTP = c

		if _, err := d.Zone(t.Context(), "code", "st", verifier, "example.org"); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v; want %v", name, err, tt.want)
		}
	}
}
