package domainchief

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"go.seamlessconnect.org/seamless/provider"
)

// URLs of Account Chief, the authorization server of Chief Tools: the
// page where users authorize clients, and the token end-point that
// Exchange posts to.
const (
	authorizeURL = "https://account.chief.app/login/oauth/authorize"
	exchangeURL  = "https://account.chief.app/api/oauth/token"
)

// scope lets an access token read the DNS records of the team's domains.
const scope = "domainchief:dns:read"

// domainType is the type of the RFC 9396 authorization details that limit
// a token to one domain of the team.
const domainType = "domainchief:domain"

// detail is an authorization detail (RFC 9396) as Account Chief takes and
// returns it: a resource the token is limited to.
type detail struct {
	Type       string `json:"type"`
	Identifier string `json:"identifier"`
}

// OAuth is an OAuth client of Account Chief registered as a confidential
// client, with redirect URL RedirectURL. It sends the user to Account
// Chief to sign in and pick a team, and trades the code that comes back
// for an access token to one domain of that team. Account Chief takes PKCE
// (RFC 7636) only with S256, and requires it. HTTP, ClientID,
// ClientSecret and RedirectURL are required.
type OAuth struct {
	// HTTP sends the token request. It must not follow redirects; see
	// [NewHTTPClient].
	HTTP HTTPClient
	// ClientID and ClientSecret identify the client.
	ClientID, ClientSecret string
	// RedirectURL is where Account Chief sends the user back, as
	// registered for the client.
	RedirectURL string
}

// Token is the access an authorization grants.
type Token struct {
	// AccessToken authorizes API calls for the domain it was asked for, in
	// the team the user picked. It expires; Seamless uses it once.
	AccessToken string
}

// AuthorizeURL returns the URL of the page where the user signs in and
// authorizes the client to read the DNS records of zone, and no other
// domain (RFC 9396 authorization details). state comes back with the user
// to RedirectURL, with a code to pass to [OAuth.Exchange], or with an
// error parameter when the user declines. It must be unguessable and tied
// to the user's browser, so the callback can tell that this browser asked
// for it. verifier is the PKCE code verifier, 43 to 128 characters of
// A-Z, a-z, 0-9 and "-._~", new for each sign-in and kept until Exchange.
func (o *OAuth) AuthorizeURL(state, verifier, zone string) (string, error) {
	if err := o.check(); err != nil {
		return "", err
	}

	if state == "" {
		return "", fmt.Errorf("domainchief: no state: %w", provider.ErrInvalidInput)
	}

	if !validVerifier(verifier) {
		return "", fmt.Errorf("domainchief: code verifier not valid: %w", provider.ErrInvalidInput)
	}

	name, err := provider.ZoneName(zone)
	if err != nil {
		return "", fmt.Errorf("domainchief: %w", err)
	}

	details, err := json.Marshal([]detail{{Type: domainType, Identifier: name}})
	if err != nil {
		return "", fmt.Errorf("domainchief: authorization details: %w: %w", provider.ErrInvalidInput, err)
	}

	query := url.Values{
		"response_type":         {"code"},
		"client_id":             {o.ClientID},
		"redirect_uri":          {o.RedirectURL},
		"scope":                 {scope},
		"state":                 {state},
		"code_challenge":        {challenge(verifier)},
		"code_challenge_method": {"S256"},
		"authorization_details": {string(details)},
	}

	return authorizeURL + "?" + query.Encode(), nil
}

// Exchange trades the code that came back, with the verifier and zone its
// AuthorizeURL was made with, for a token. It returns an error wrapping
// provider.ErrUnauthorized when Account Chief refuses the code, which is
// expired, used, not issued to this client or not for this verifier, or
// when the user did not grant the scope to read DNS records, and another
// error of package provider when the call fails or the token is limited
// to other resources than zone. A token that comes back without
// authorization details, from an Account Chief that does not limit
// tokens, is taken as it is.
func (o *OAuth) Exchange(ctx context.Context, code, verifier, zone string) (*Token, error) {
	if err := o.check(); err != nil {
		return nil, err
	}

	if code == "" || !validVerifier(verifier) {
		return nil, fmt.Errorf("domainchief: no code, or code verifier not valid: %w", provider.ErrInvalidInput)
	}

	name, err := provider.ZoneName(zone)
	if err != nil {
		return nil, fmt.Errorf("domainchief: %w", err)
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {o.ClientID},
		"client_secret": {o.ClientSecret},
		"code":          {code},
		"redirect_uri":  {o.RedirectURL},
		"code_verifier": {verifier},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, exchangeURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("domainchief: token request: %w: %w", provider.ErrAPI, err)
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	status, answer, err := send(o.HTTP, req)
	if err != nil {
		return nil, fmt.Errorf("domainchief: token request: %w", err)
	}

	if err := oauthError(status, answer); err != nil {
		return nil, fmt.Errorf("domainchief: token request: %w", err)
	}

	var resp struct {
		AccessToken string    `json:"access_token"`
		TokenType   string    `json:"token_type"`
		Scope       *string   `json:"scope"`
		Details     *[]detail `json:"authorization_details"`
	}

	switch err := json.Unmarshal(answer, &resp); {
	case err != nil:
		return nil, fmt.Errorf("domainchief: token request: %w: answer is not valid JSON: %w", provider.ErrAPI, err)
	case resp.AccessToken == "" || !strings.EqualFold(resp.TokenType, "bearer"):
		return nil, fmt.Errorf("domainchief: token request: %w: answer has no bearer token", provider.ErrAPI)
	case resp.Scope != nil && !slices.Contains(strings.Fields(*resp.Scope), scope):
		// A token without the scope would only be refused by the API.
		return nil, fmt.Errorf("domainchief: token request: %w: %s not granted", provider.ErrUnauthorized, scope)
	case resp.Details != nil && !slices.Equal(*resp.Details, []detail{{Type: domainType, Identifier: name}}):
		return nil, fmt.Errorf("domainchief: token request: %w: token not limited to %s", provider.ErrAPI, name)
	}

	return &Token{AccessToken: resp.AccessToken}, nil
}

// Client returns a Client for the team of t, through the same HTTP client
// as o.
func (o *OAuth) Client(t *Token) *Client {
	return &Client{HTTP: o.HTTP, Token: t.AccessToken}
}

// check returns an error for an OAuth that is not configured.
func (o *OAuth) check() error {
	if o.HTTP == nil || o.ClientID == "" || o.ClientSecret == "" || o.RedirectURL == "" {
		return fmt.Errorf("domainchief: OAuth needs an HTTP client, client ID, client secret and redirect URL: %w", provider.ErrInvalidInput)
	}

	return nil
}

// validVerifier reports whether v is a PKCE code verifier: 43 to 128
// unreserved characters (RFC 7636 Section 4.1).
func validVerifier(v string) bool {
	if len(v) < 43 || len(v) > 128 {
		return false
	}

	for _, c := range []byte(v) {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '-' || c == '.' || c == '_' || c == '~':
		default:
			return false
		}
	}

	return true
}

// challenge returns the S256 code challenge of verifier: its SHA-256 in
// base64url without padding (RFC 7636 Section 4.2).
func challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))

	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// oauthErrors are the error codes of a token end-point (RFC 6749 Section
// 5.2). Only these are quoted in errors: any other value could echo what
// was sent, such as the client secret.
var oauthErrors = map[string]bool{
	"invalid_request":        true,
	"invalid_client":         true,
	"invalid_grant":          true,
	"unauthorized_client":    true,
	"unsupported_grant_type": true,
	"invalid_scope":          true,
}

// oauthError returns the error for an answer of the token end-point with
// status code, or nil for 200 OK. invalid_grant means the code or verifier
// is not good; any other refusal means the client is not configured as
// Account Chief has it.
func oauthError(code int, body []byte) error {
	if code == http.StatusOK {
		return nil
	}

	if code == http.StatusTooManyRequests {
		return provider.ErrRateLimited
	}

	var e struct {
		Error string `json:"error"`
	}

	_ = json.Unmarshal(body, &e)

	if code == http.StatusBadRequest && e.Error == "invalid_grant" {
		return fmt.Errorf("%w: code refused", provider.ErrUnauthorized)
	}

	if oauthErrors[e.Error] {
		return fmt.Errorf("%w: status %d: %s", provider.ErrAPI, code, e.Error)
	}

	return fmt.Errorf("%w: status %d", provider.ErrAPI, code)
}
