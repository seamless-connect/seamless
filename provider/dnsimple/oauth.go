package dnsimple

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"go.seamlessconnect.org/seamless/provider"
)

// OAuth is a DNSimple OAuth application registered as a confidential
// client (https://developer.dnsimple.com/v2/oauth/). It sends the user to
// DNSimple to authorize it, and trades the code DNSimple sends back for an
// access token to the account the user picked. HTTP, ClientID,
// ClientSecret and RedirectURL are required.
type OAuth struct {
	// HTTP sends the token request. It must not follow redirects; see
	// [NewHTTPClient].
	HTTP HTTPClient
	// ClientID and ClientSecret identify the application.
	ClientID, ClientSecret string
	// RedirectURL is where DNSimple sends the user back, as registered for
	// the application.
	RedirectURL string
	// Sandbox uses an application registered at the sandbox, which only
	// the sandbox knows, instead of production.
	Sandbox bool
}

// Token is the access an authorization grants.
type Token struct {
	// AccessToken authorizes API calls. DNSimple sets no expiry; the user
	// can revoke it.
	AccessToken string
	// Account is the numeric ID of the account the user authorized.
	Account string
}

// AuthorizeURL returns the URL of the page where the user authorizes the
// application. state comes back with the user to RedirectURL, with a code
// to pass to [OAuth.Exchange], or with an error parameter when the user
// declines. It must be unguessable and tied to the user's browser, so the
// callback can tell that this browser asked for it.
func (o *OAuth) AuthorizeURL(state string) (string, error) {
	if err := o.check(); err != nil {
		return "", err
	}

	if state == "" {
		return "", fmt.Errorf("dnsimple: no state: %w", provider.ErrInvalidInput)
	}

	base := productionAppURL
	if o.Sandbox {
		base = sandboxAppURL
	}

	query := url.Values{
		"response_type": {"code"},
		"client_id":     {o.ClientID},
		"redirect_uri":  {o.RedirectURL},
		"state":         {state},
	}

	return base + "oauth/authorize?" + query.Encode(), nil
}

// Exchange trades the code that came back with state for a token. It
// returns an error wrapping provider.ErrUnauthorized when DNSimple refuses
// the code, which is expired, used or not issued to this application, and
// another error of package provider when the call fails.
func (o *OAuth) Exchange(ctx context.Context, code, state string) (*Token, error) {
	if err := o.check(); err != nil {
		return nil, err
	}

	if code == "" || state == "" {
		return nil, fmt.Errorf("dnsimple: no code or state: %w", provider.ErrInvalidInput)
	}

	body, err := json.Marshal(map[string]string{
		"grant_type":    "authorization_code",
		"client_id":     o.ClientID,
		"client_secret": o.ClientSecret,
		"code":          code,
		"redirect_uri":  o.RedirectURL,
		"state":         state,
	})
	if err != nil {
		return nil, fmt.Errorf("dnsimple: token request: %w: %w", provider.ErrAPI, err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL(o.Sandbox)+"oauth/access_token", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("dnsimple: token request: %w: %w", provider.ErrAPI, err)
	}

	req.Header.Set("Content-Type", "application/json")

	status, answer, err := send(o.HTTP, req)
	if err != nil {
		return nil, fmt.Errorf("dnsimple: token request: %w", err)
	}

	if err := oauthError(status, answer); err != nil {
		return nil, fmt.Errorf("dnsimple: token request: %w", err)
	}

	var resp struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		AccountID   int64  `json:"account_id"`
	}

	switch err := json.Unmarshal(answer, &resp); {
	case err != nil:
		return nil, fmt.Errorf("dnsimple: token request: %w: answer is not valid JSON: %w", provider.ErrAPI, err)
	case resp.AccessToken == "" || !strings.EqualFold(resp.TokenType, "bearer") || resp.AccountID <= 0:
		return nil, fmt.Errorf("dnsimple: token request: %w: answer has no bearer token or account ID", provider.ErrAPI)
	}

	return &Token{AccessToken: resp.AccessToken, Account: strconv.FormatInt(resp.AccountID, 10)}, nil
}

// Client returns a Client for the account of t, through the same HTTP
// client and API as o.
func (o *OAuth) Client(t *Token) *Client {
	return &Client{HTTP: o.HTTP, Token: t.AccessToken, Account: t.Account, Sandbox: o.Sandbox}
}

// check returns an error for an OAuth that is not configured.
func (o *OAuth) check() error {
	if o.HTTP == nil || o.ClientID == "" || o.ClientSecret == "" || o.RedirectURL == "" {
		return fmt.Errorf("dnsimple: OAuth needs an HTTP client, client ID, client secret and redirect URL: %w", provider.ErrInvalidInput)
	}

	return nil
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
// status code, or nil for 200 OK. invalid_grant means the code is not
// good; any other refusal means the application is not configured as
// DNSimple has it.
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
