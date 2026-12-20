package dnsimple_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"go.seamlessconnect.org/seamless/provider"
	"go.seamlessconnect.org/seamless/provider/dnsimple"
)

const redirectURL = "http://localhost:8090/oauth/dnsimple/callback"

// tokenServer answers token requests with one reply and records the URL
// and body of each. It fails the test for a request that is not a JSON
// POST without an Authorization header.
type tokenServer struct {
	t      *testing.T
	reply  reply
	err    error
	urls   []string
	bodies []map[string]string
}

func (s *tokenServer) Do(req *http.Request) (*http.Response, error) {
	s.urls = append(s.urls, req.URL.String())

	if req.Method != http.MethodPost || req.Header.Get("Content-Type") != "application/json" ||
		req.Header.Get("Accept") != "application/json" || req.Header.Get("Authorization") != "" {
		s.t.Errorf("request %s %s with headers %v", req.Method, req.URL, req.Header)
	}

	var body map[string]string
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
		s.t.Errorf("request body: %v", err)
	}

	s.bodies = append(s.bodies, body)

	if s.err != nil {
		return nil, s.err
	}

	return &http.Response{
		StatusCode: s.reply.status,
		Body:       io.NopCloser(strings.NewReader(s.reply.body)),
		Request:    req,
	}, nil
}

func oauth(s dnsimple.HTTPClient) *dnsimple.OAuth {
	return &dnsimple.OAuth{HTTP: s, ClientID: "client-id", ClientSecret: "client-secret", RedirectURL: redirectURL}
}

func TestAuthorizeURL(t *testing.T) {
	for sandbox, base := range map[bool]string{
		false: "https://app.dnsimple.com/oauth/authorize",
		true:  "https://app.sandbox.dnsimple.com/oauth/authorize",
	} {
		o := oauth(&tokenServer{t: t})
		o.Sandbox = sandbox

		got, err := o.AuthorizeURL("st&te=1")
		if err != nil {
			t.Fatal(err)
		}

		u, err := url.Parse(got)
		if err != nil {
			t.Fatal(err)
		}

		if page := u.Scheme + "://" + u.Host + u.Path; page != base {
			t.Errorf("sandbox %v: page %s; want %s", sandbox, page, base)
		}

		want := url.Values{
			"response_type": {"code"},
			"client_id":     {"client-id"},
			"redirect_uri":  {redirectURL},
			"state":         {"st&te=1"},
		}
		if !reflect.DeepEqual(u.Query(), want) {
			t.Errorf("sandbox %v: query %v; want %v", sandbox, u.Query(), want)
		}
	}
}

func TestOAuthConfig(t *testing.T) {
	for name, o := range map[string]*dnsimple.OAuth{
		"no HTTP client":   {ClientID: "client-id", ClientSecret: "client-secret", RedirectURL: redirectURL},
		"no client ID":     {HTTP: &tokenServer{t: t}, ClientSecret: "client-secret", RedirectURL: redirectURL},
		"no client secret": {HTTP: &tokenServer{t: t}, ClientID: "client-id", RedirectURL: redirectURL},
		"no redirect URL":  {HTTP: &tokenServer{t: t}, ClientID: "client-id", ClientSecret: "client-secret"},
	} {
		t.Run(name, func(t *testing.T) {
			if u, err := o.AuthorizeURL("state"); !errors.Is(err, provider.ErrInvalidInput) || u != "" {
				t.Errorf("AuthorizeURL: got %q, %v; want ErrInvalidInput", u, err)
			}

			if tok, err := o.Exchange(t.Context(), "code", "state"); !errors.Is(err, provider.ErrInvalidInput) || tok != nil {
				t.Errorf("Exchange: got %v, %v; want ErrInvalidInput", tok, err)
			}
		})
	}

	s := &tokenServer{t: t}
	o := oauth(s)

	if u, err := o.AuthorizeURL(""); !errors.Is(err, provider.ErrInvalidInput) || u != "" {
		t.Errorf("AuthorizeURL without state: got %q, %v; want ErrInvalidInput", u, err)
	}

	for _, args := range [][2]string{{"", "state"}, {"code", ""}} {
		if tok, err := o.Exchange(t.Context(), args[0], args[1]); !errors.Is(err, provider.ErrInvalidInput) || tok != nil {
			t.Errorf("Exchange(%q, %q): got %v, %v; want ErrInvalidInput", args[0], args[1], tok, err)
		}
	}

	if s.urls != nil {
		t.Errorf("asked %v; want no requests", s.urls)
	}
}

func TestExchange(t *testing.T) {
	for sandbox, endpoint := range map[bool]string{
		false: "https://api.dnsimple.com/v2/oauth/access_token",
		true:  "https://api.sandbox.dnsimple.com/v2/oauth/access_token",
	} {
		s := &tokenServer{t: t, reply: reply{http.StatusOK, `{"access_token":"granted","token_type":"Bearer","scope":null,"account_id":1010}`}}
		o := oauth(s)
		o.Sandbox = sandbox

		tok, err := o.Exchange(t.Context(), "the-code", "the-state")
		if err != nil {
			t.Fatal(err)
		}

		if want := (&dnsimple.Token{AccessToken: "granted", Account: "1010"}); !reflect.DeepEqual(tok, want) {
			t.Errorf("sandbox %v: got %+v; want %+v", sandbox, tok, want)
		}

		if want := []string{endpoint}; !reflect.DeepEqual(s.urls, want) {
			t.Errorf("sandbox %v: asked %v; want %v", sandbox, s.urls, want)
		}

		want := map[string]string{
			"grant_type":    "authorization_code",
			"client_id":     "client-id",
			"client_secret": "client-secret",
			"code":          "the-code",
			"redirect_uri":  redirectURL,
			"state":         "the-state",
		}
		if len(s.bodies) != 1 || !reflect.DeepEqual(s.bodies[0], want) {
			t.Errorf("sandbox %v: sent %v; want %v", sandbox, s.bodies, want)
		}
	}
}

func TestExchangeErrors(t *testing.T) {
	tests := []struct {
		name  string
		reply reply
		err   error
		text  string
	}{
		{name: "code refused", reply: reply{http.StatusBadRequest, `{"error":"invalid_grant","error_description":"expired"}`}, err: provider.ErrUnauthorized},
		{name: "grant error with another status", reply: reply{http.StatusInternalServerError, `{"error":"invalid_grant"}`}, err: provider.ErrAPI, text: "status 500"},
		{name: "bad request", reply: reply{http.StatusBadRequest, `{"error":"invalid_request"}`}, err: provider.ErrAPI, text: "status 400: invalid_request"},
		{name: "client refused", reply: reply{http.StatusUnauthorized, `{"error":"invalid_client"}`}, err: provider.ErrAPI, text: "status 401: invalid_client"},
		{name: "unknown error", reply: reply{http.StatusBadRequest, `{"error":"invalid_client: client-secret"}`}, err: provider.ErrAPI, text: "status 400"},
		{name: "rate limited", reply: reply{http.StatusTooManyRequests, ``}, err: provider.ErrRateLimited},
		{name: "server error", reply: reply{http.StatusInternalServerError, `oops`}, err: provider.ErrAPI, text: "status 500"},
		{name: "not JSON", reply: reply{http.StatusOK, `oops`}, err: provider.ErrAPI},
		{name: "no token", reply: reply{http.StatusOK, `{"token_type":"bearer","account_id":1}`}, err: provider.ErrAPI},
		{name: "other token type", reply: reply{http.StatusOK, `{"access_token":"x","token_type":"mac","account_id":1}`}, err: provider.ErrAPI},
		{name: "no account", reply: reply{http.StatusOK, `{"access_token":"x","token_type":"bearer"}`}, err: provider.ErrAPI},
		{name: "account zero", reply: reply{http.StatusOK, `{"access_token":"x","token_type":"bearer","account_id":0}`}, err: provider.ErrAPI},
		{name: "negative account", reply: reply{http.StatusOK, `{"access_token":"x","token_type":"bearer","account_id":-1}`}, err: provider.ErrAPI},
		{name: "answer too large", reply: reply{http.StatusOK, `{"access_token":"` + strings.Repeat("x", 1<<20) + `"}`}, err: provider.ErrAPI},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tok, err := oauth(&tokenServer{t: t, reply: tt.reply}).Exchange(t.Context(), "code", "state")
			if !errors.Is(err, tt.err) || tok != nil {
				t.Fatalf("got %v, %v; want %v", tok, err, tt.err)
			}

			if !strings.HasPrefix(err.Error(), "dnsimple: ") || !strings.Contains(err.Error(), tt.text) {
				t.Errorf("error %q; want the package name and %q", err, tt.text)
			}

			if strings.Contains(err.Error(), "client-secret") {
				t.Errorf("error %q quotes the client secret", err)
			}

			if !errors.Is(tt.err, provider.ErrUnauthorized) && errors.Is(err, provider.ErrUnauthorized) {
				t.Errorf("error %q is ErrUnauthorized", err)
			}
		})
	}
}

func TestExchangeUnreachable(t *testing.T) {
	tok, err := oauth(&tokenServer{t: t, err: errors.New("connection refused")}).Exchange(t.Context(), "code", "state")
	if !errors.Is(err, provider.ErrAPI) || tok != nil {
		t.Fatalf("got %v, %v; want ErrAPI", tok, err)
	}
}

func TestOAuthClient(t *testing.T) {
	s := &server{t: t, replies: map[string]reply{
		"https://api.sandbox.dnsimple.com/v2/1010/zones/example.com": {http.StatusOK, `{"data":{"name":"example.com","active":true}}`},
	}}

	o := oauth(s)
	o.Sandbox = true

	c := o.Client(&dnsimple.Token{AccessToken: token, Account: account})
	if c.HTTP != s || c.Token != token || c.Account != account || !c.Sandbox {
		t.Fatalf("got %+v", c)
	}

	if err := c.CheckZone(t.Context(), "example.com"); err != nil {
		t.Fatal(err)
	}
}

// redirector answers every request with a redirect whose Location holds a
// code.
type redirector struct{}

func (redirector) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusTemporaryRedirect,
		Header:     http.Header{"Location": {"https://callback.example/?code=leaked-code"}},
		Body:       http.NoBody,
		Request:    req,
	}, nil
}

func TestRedirectNotQuoted(t *testing.T) {
	hc := dnsimple.NewHTTPClient()
	hc.Transport = redirector{}

	o := oauth(hc)

	tok, err := o.Exchange(t.Context(), "code", "state")
	if !errors.Is(err, provider.ErrAPI) || tok != nil {
		t.Fatalf("Exchange: got %v, %v; want ErrAPI", tok, err)
	}

	if strings.Contains(err.Error(), "leaked-code") || !strings.Contains(err.Error(), "POST https://api.dnsimple.com/v2/oauth/access_token") {
		t.Errorf("Exchange: error %q; want the request URL and not the Location", err)
	}

	err = o.Client(&dnsimple.Token{AccessToken: token, Account: account}).CheckZone(t.Context(), "example.com")
	if !errors.Is(err, provider.ErrAPI) || strings.Contains(err.Error(), "leaked-code") {
		t.Errorf("CheckZone: error %v; want ErrAPI without the Location", err)
	}
}

func TestExchangeErrorCodes(t *testing.T) {
	for _, code := range []string{"invalid_request", "invalid_client", "unauthorized_client", "unsupported_grant_type", "invalid_scope"} {
		_, err := oauth(&tokenServer{t: t, reply: reply{http.StatusBadRequest, `{"error":"` + code + `"}`}}).Exchange(t.Context(), "code", "state")
		if !errors.Is(err, provider.ErrAPI) || !strings.HasSuffix(err.Error(), "status 400: "+code) {
			t.Errorf("%s: got %v; want ErrAPI naming it", code, err)
		}
	}
}
