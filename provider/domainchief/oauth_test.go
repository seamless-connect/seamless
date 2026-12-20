package domainchief_test

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"go.seamlessconnect.org/seamless/provider"
	"go.seamlessconnect.org/seamless/provider/domainchief"
)

const (
	redirectURL = "http://localhost:8090/oauth/domainchief/callback"
	tokenURL    = "https://account.chief.app/api/oauth/token"
	// verifier is a PKCE code verifier of 43 characters, the shortest.
	verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ0123-._"
)

// tokenServer answers token requests with one reply and records the URL
// and form of each. It fails the test for a request that is not a form
// POST without an Authorization header.
type tokenServer struct {
	t     *testing.T
	reply reply
	err   error
	urls  []string
	forms []url.Values
}

func (s *tokenServer) Do(req *http.Request) (*http.Response, error) {
	s.urls = append(s.urls, req.URL.String())

	if req.Method != http.MethodPost || req.Header.Get("Content-Type") != "application/x-www-form-urlencoded" ||
		req.Header.Get("Accept") != "application/json" || req.Header.Get("Authorization") != "" {
		s.t.Errorf("request %s %s with headers %v", req.Method, req.URL, req.Header)
	}

	body, err := io.ReadAll(req.Body)
	if err != nil {
		s.t.Errorf("request body: %v", err)
	}

	form, err := url.ParseQuery(string(body))
	if err != nil {
		s.t.Errorf("request body %q: %v", body, err)
	}

	s.forms = append(s.forms, form)

	if s.err != nil {
		return nil, s.err
	}

	return &http.Response{
		StatusCode: s.reply.status,
		Body:       io.NopCloser(strings.NewReader(s.reply.body)),
		Request:    req,
	}, nil
}

func oauth(s domainchief.HTTPClient) *domainchief.OAuth {
	return &domainchief.OAuth{HTTP: s, ClientID: "client-id", ClientSecret: "client-secret", RedirectURL: redirectURL}
}

func TestAuthorizeURL(t *testing.T) {
	got, err := oauth(&tokenServer{t: t}).AuthorizeURL("st&te=1", verifier, "Example.ORG.")
	if err != nil {
		t.Fatal(err)
	}

	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}

	if page := u.Scheme + "://" + u.Host + u.Path; page != "https://account.chief.app/login/oauth/authorize" {
		t.Errorf("page %s", page)
	}

	sum := sha256.Sum256([]byte(verifier))

	want := url.Values{
		"response_type":         {"code"},
		"client_id":             {"client-id"},
		"redirect_uri":          {redirectURL},
		"scope":                 {"domainchief:dns:read"},
		"state":                 {"st&te=1"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
		"authorization_details": {`[{"type":"domainchief:domain","identifier":"example.org"}]`},
	}
	if !reflect.DeepEqual(u.Query(), want) {
		t.Errorf("query %v; want %v", u.Query(), want)
	}

	if strings.Contains(got, verifier) {
		t.Errorf("URL %s holds the verifier", got)
	}
}

func TestAuthorizeURLZone(t *testing.T) {
	o := oauth(&tokenServer{t: t})

	got, err := o.AuthorizeURL("state", verifier, "bücher.example")
	if err != nil {
		t.Fatal(err)
	}

	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}

	if d := u.Query().Get("authorization_details"); d != `[{"type":"domainchief:domain","identifier":"xn--bcher-kva.example"}]` {
		t.Errorf("authorization details %s; want the A-label", d)
	}

	for _, zone := range []string{"", "not a domain", "example"} {
		if u, err := o.AuthorizeURL("state", verifier, zone); !errors.Is(err, provider.ErrInvalidInput) || u != "" {
			t.Errorf("zone %q: got %q, %v; want ErrInvalidInput", zone, u, err)
		}

		if tok, err := o.Exchange(t.Context(), "code", verifier, zone); !errors.Is(err, provider.ErrInvalidInput) || tok != nil {
			t.Errorf("Exchange for zone %q: got %v, %v; want ErrInvalidInput", zone, tok, err)
		}
	}
}

// TestChallengeVector checks the challenge against the example of RFC 7636
// Appendix B.
func TestChallengeVector(t *testing.T) {
	got, err := oauth(&tokenServer{t: t}).AuthorizeURL("state", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", "example.org")
	if err != nil {
		t.Fatal(err)
	}

	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}

	if c := u.Query().Get("code_challenge"); c != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Errorf("challenge %s", c)
	}
}

func TestVerifier(t *testing.T) {
	o := oauth(&tokenServer{t: t})

	for _, v := range []string{verifier, strings.Repeat("~", 128), strings.Repeat("Z", 43) + "z09"} {
		if _, err := o.AuthorizeURL("state", v, "example.org"); err != nil {
			t.Errorf("verifier %q: %v", v, err)
		}
	}

	for _, v := range []string{
		"",
		verifier[1:],
		strings.Repeat("a", 129),
		verifier[1:] + "+",
		verifier[1:] + "/",
		verifier[1:] + "=",
		verifier[1:] + " ",
		verifier[1:] + "é",
	} {
		if u, err := o.AuthorizeURL("state", v, "example.org"); !errors.Is(err, provider.ErrInvalidInput) || u != "" {
			t.Errorf("AuthorizeURL with verifier %q: got %q, %v; want ErrInvalidInput", v, u, err)
		}

		if tok, err := o.Exchange(t.Context(), "code", v, "example.org"); !errors.Is(err, provider.ErrInvalidInput) || tok != nil {
			t.Errorf("Exchange with verifier %q: got %v, %v; want ErrInvalidInput", v, tok, err)
		}
	}
}

func TestOAuthConfig(t *testing.T) {
	for name, o := range map[string]*domainchief.OAuth{
		"no HTTP client":   {ClientID: "client-id", ClientSecret: "client-secret", RedirectURL: redirectURL},
		"no client ID":     {HTTP: &tokenServer{t: t}, ClientSecret: "client-secret", RedirectURL: redirectURL},
		"no client secret": {HTTP: &tokenServer{t: t}, ClientID: "client-id", RedirectURL: redirectURL},
		"no redirect URL":  {HTTP: &tokenServer{t: t}, ClientID: "client-id", ClientSecret: "client-secret"},
	} {
		t.Run(name, func(t *testing.T) {
			if u, err := o.AuthorizeURL("state", verifier, "example.org"); !errors.Is(err, provider.ErrInvalidInput) || u != "" {
				t.Errorf("AuthorizeURL: got %q, %v; want ErrInvalidInput", u, err)
			}

			if tok, err := o.Exchange(t.Context(), "code", verifier, "example.org"); !errors.Is(err, provider.ErrInvalidInput) || tok != nil {
				t.Errorf("Exchange: got %v, %v; want ErrInvalidInput", tok, err)
			}
		})
	}

	s := &tokenServer{t: t}
	o := oauth(s)

	if u, err := o.AuthorizeURL("", verifier, "example.org"); !errors.Is(err, provider.ErrInvalidInput) || u != "" {
		t.Errorf("AuthorizeURL without state: got %q, %v; want ErrInvalidInput", u, err)
	}

	if tok, err := o.Exchange(t.Context(), "", verifier, "example.org"); !errors.Is(err, provider.ErrInvalidInput) || tok != nil {
		t.Errorf("Exchange without code: got %v, %v; want ErrInvalidInput", tok, err)
	}

	if s.urls != nil {
		t.Errorf("asked %v; want no requests", s.urls)
	}
}

func TestExchange(t *testing.T) {
	for _, answer := range []string{
		`{"token_type":"Bearer","expires_in":3600,"access_token":"granted","scope":"domainchief:dns:read"}`,
		`{"token_type":"bearer","access_token":"granted","scope":"openid domainchief:dns:read"}`,
		`{"token_type":"Bearer","access_token":"granted"}`,
		`{"token_type":"Bearer","access_token":"granted","authorization_details":null}`,
		`{"token_type":"Bearer","access_token":"granted","scope":"domainchief:dns:read","authorization_details":[{"type":"domainchief:domain","identifier":"example.org"}]}`,
	} {
		s := &tokenServer{t: t, reply: reply{http.StatusOK, answer}}

		tok, err := oauth(s).Exchange(t.Context(), "the-code", verifier, "Example.ORG.")
		if err != nil {
			t.Fatalf("%s: %v", answer, err)
		}

		if want := (&domainchief.Token{AccessToken: "granted"}); !reflect.DeepEqual(tok, want) {
			t.Errorf("%s: got %+v; want %+v", answer, tok, want)
		}

		if want := []string{tokenURL}; !reflect.DeepEqual(s.urls, want) {
			t.Errorf("asked %v; want %v", s.urls, want)
		}

		want := url.Values{
			"grant_type":    {"authorization_code"},
			"client_id":     {"client-id"},
			"client_secret": {"client-secret"},
			"code":          {"the-code"},
			"redirect_uri":  {redirectURL},
			"code_verifier": {verifier},
		}
		if len(s.forms) != 1 || !reflect.DeepEqual(s.forms[0], want) {
			t.Errorf("sent %v; want %v", s.forms, want)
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
		{name: "scope not granted", reply: reply{http.StatusOK, `{"access_token":"x","token_type":"Bearer","scope":"openid"}`}, err: provider.ErrUnauthorized, text: "domainchief:dns:read not granted"},
		{name: "no scope granted", reply: reply{http.StatusOK, `{"access_token":"x","token_type":"Bearer","scope":""}`}, err: provider.ErrUnauthorized},
		{name: "scope prefix", reply: reply{http.StatusOK, `{"access_token":"x","token_type":"Bearer","scope":"domainchief:dns:read:x"}`}, err: provider.ErrUnauthorized},
		{name: "grant error with another status", reply: reply{http.StatusInternalServerError, `{"error":"invalid_grant"}`}, err: provider.ErrAPI, text: "status 500"},
		{name: "bad request", reply: reply{http.StatusBadRequest, `{"error":"invalid_request"}`}, err: provider.ErrAPI, text: "status 400: invalid_request"},
		{name: "client refused", reply: reply{http.StatusUnauthorized, `{"error":"invalid_client"}`}, err: provider.ErrAPI, text: "status 401: invalid_client"},
		{name: "unknown error", reply: reply{http.StatusBadRequest, `{"error":"invalid_client: client-secret"}`}, err: provider.ErrAPI, text: "status 400"},
		{name: "rate limited", reply: reply{http.StatusTooManyRequests, ``}, err: provider.ErrRateLimited},
		{name: "server error", reply: reply{http.StatusInternalServerError, `oops`}, err: provider.ErrAPI, text: "status 500"},
		{name: "not JSON", reply: reply{http.StatusOK, `oops`}, err: provider.ErrAPI},
		{name: "no token", reply: reply{http.StatusOK, `{"token_type":"bearer"}`}, err: provider.ErrAPI},
		{name: "other token type", reply: reply{http.StatusOK, `{"access_token":"x","token_type":"mac"}`}, err: provider.ErrAPI},
		{name: "another domain", reply: reply{http.StatusOK, `{"access_token":"x","token_type":"Bearer","authorization_details":[{"type":"domainchief:domain","identifier":"example.net"}]}`}, err: provider.ErrAPI, text: "token not limited to example.org"},
		{name: "another domain too", reply: reply{http.StatusOK, `{"access_token":"x","token_type":"Bearer","authorization_details":[{"type":"domainchief:domain","identifier":"example.org"},{"type":"domainchief:domain","identifier":"example.net"}]}`}, err: provider.ErrAPI},
		{name: "a contact", reply: reply{http.StatusOK, `{"access_token":"x","token_type":"Bearer","authorization_details":[{"type":"domainchief:domain","identifier":"example.org"},{"type":"domainchief:contact","identifier":"C1"}]}`}, err: provider.ErrAPI},
		{name: "another type", reply: reply{http.StatusOK, `{"access_token":"x","token_type":"Bearer","authorization_details":[{"type":"domainchief:contact","identifier":"example.org"}]}`}, err: provider.ErrAPI},
		{name: "no details", reply: reply{http.StatusOK, `{"access_token":"x","token_type":"Bearer","authorization_details":[]}`}, err: provider.ErrAPI},
		{name: "details not a list", reply: reply{http.StatusOK, `{"access_token":"x","token_type":"Bearer","authorization_details":{"type":"domainchief:domain","identifier":"example.org"}}`}, err: provider.ErrAPI},
		{name: "answer too large", reply: reply{http.StatusOK, `{"access_token":"` + strings.Repeat("x", 1<<20) + `"}`}, err: provider.ErrAPI},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tok, err := oauth(&tokenServer{t: t, reply: tt.reply}).Exchange(t.Context(), "code", verifier, "example.org")
			if !errors.Is(err, tt.err) || tok != nil {
				t.Fatalf("got %v, %v; want %v", tok, err, tt.err)
			}

			if !strings.HasPrefix(err.Error(), "domainchief: ") || !strings.Contains(err.Error(), tt.text) {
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

func TestExchangeErrorCodes(t *testing.T) {
	for _, code := range []string{"invalid_request", "invalid_client", "unauthorized_client", "unsupported_grant_type", "invalid_scope"} {
		_, err := oauth(&tokenServer{t: t, reply: reply{http.StatusBadRequest, `{"error":"` + code + `"}`}}).Exchange(t.Context(), "code", verifier, "example.org")
		if !errors.Is(err, provider.ErrAPI) || !strings.HasSuffix(err.Error(), "status 400: "+code) {
			t.Errorf("%s: got %v; want ErrAPI naming it", code, err)
		}
	}
}

func TestExchangeUnreachable(t *testing.T) {
	tok, err := oauth(&tokenServer{t: t, err: errors.New("connection refused")}).Exchange(t.Context(), "code", verifier, "example.org")
	if !errors.Is(err, provider.ErrAPI) || tok != nil {
		t.Fatalf("got %v, %v; want ErrAPI", tok, err)
	}
}

func TestOAuthClient(t *testing.T) {
	s := &server{t: t, replies: map[string]reply{list: {http.StatusOK, page(1, 1)}}}

	c := oauth(s).Client(&domainchief.Token{AccessToken: token})
	if c.HTTP != s || c.Token != token {
		t.Fatalf("got %+v", c)
	}

	if _, err := c.Records(t.Context(), "example.org"); err != nil {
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
	hc := domainchief.NewHTTPClient()
	hc.Transport = redirector{}

	o := oauth(hc)

	tok, err := o.Exchange(t.Context(), "code", verifier, "example.org")
	if !errors.Is(err, provider.ErrAPI) || tok != nil {
		t.Fatalf("Exchange: got %v, %v; want ErrAPI", tok, err)
	}

	if strings.Contains(err.Error(), "leaked-code") || !strings.Contains(err.Error(), "POST "+tokenURL) {
		t.Errorf("Exchange: error %q; want the request URL and not the Location", err)
	}

	_, err = o.Client(&domainchief.Token{AccessToken: token}).Records(t.Context(), "example.org")
	if !errors.Is(err, provider.ErrAPI) || strings.Contains(err.Error(), "leaked-code") {
		t.Errorf("Records: error %v; want ErrAPI without the Location", err)
	}
}
