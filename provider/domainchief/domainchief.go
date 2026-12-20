// Package domainchief is the driver for Domain Chief, through its API v1
// (https://docs.chief.tools/developers/domainchief).
//
// [Provider] describes Domain Chief for a [provider.Registry]. [OAuth] gets
// an access token to one domain through Account Chief, Chief Tools'
// authorization server, and a [Client] calls the API with it. For now the Client reads: it lists
// the records of a zone. [Driver] puts them together for one sign-in.
//
// Domain Chief has Domain Connect of its own: its hosted zones publish a
// _domainconnect record, and Seamless sends apply requests for them there.
// This driver serves the zones without that record, and test domains:
// Domain Chief manages .example domains for free, so a domain such as
// sc-domainchief-test1.example tests the flow against the real API.
package domainchief

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"go.seamlessconnect.org/seamless/dc/dnszone"
	"go.seamlessconnect.org/seamless/provider"
)

// apiURL is the base URL of the API.
const apiURL = "https://domain.chief.app/api/v1/"

const (
	// perPage is the most records the API returns per page.
	perPage = 100
	// maxPages bounds a zone listing at 10,000 records.
	maxPages = 100
	// maxBody bounds a response body. A page of 100 records is about
	// 40 KB.
	maxBody = 1 << 20
	// maxMessage bounds the error message of the API quoted in errors.
	maxMessage = 200
)

// Provider returns the description of Domain Chief. Its name servers are
// ns.domainchief.app, ns.domainchief.eu, ns.domainchief.net and
// ns.domainchief.nl.
func Provider() provider.Provider {
	return provider.Provider{
		ID:   "domainchief",
		Name: "Domain Chief",
		NameServers: []string{
			"domainchief.app",
			"domainchief.eu",
			"domainchief.net",
			"domainchief.nl",
		},
	}
}

// HTTPClient sends HTTP requests. An *http.Client implements it. Requests
// carry the access token or the client secret, so the client must not
// follow redirects: use one from [NewHTTPClient].
type HTTPClient interface {
	Do(req *http.Request) (*http.Response, error)
}

// errRedirect is returned by a client from NewHTTPClient for a redirect.
var errRedirect = errors.New("domainchief: redirect not followed")

// NewHTTPClient returns an HTTP client for the API and Account Chief. It
// follows no redirects, so credentials go nowhere else, and it bounds each
// request to 30 seconds.
func NewHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errRedirect
		},
	}
}

// Client calls the Domain Chief API with an access token. HTTP and Token
// are required. An OAuth token belongs to the team the user picked when
// they signed in, so requests need not name one.
type Client struct {
	// HTTP sends the requests. It must not follow redirects; see
	// [NewHTTPClient].
	HTTP HTTPClient
	// Token is the access token.
	Token string
}

// Records returns every record of zone. It returns an error wrapping
// provider.ErrZoneNotFound when the team does not hold zone, or holds it
// without Domain Chief's hosted DNS, and another error of package provider
// when the API call fails.
func (c *Client) Records(ctx context.Context, zone string) ([]dnszone.Record, error) {
	name, err := c.check(zone)
	if err != nil {
		return nil, err
	}

	var records []dnszone.Record

	for page := 1; ; page++ {
		var resp struct {
			Data *[]apiRecord `json:"data"`
			Meta *struct {
				CurrentPage int `json:"current_page"`
				LastPage    int `json:"last_page"`
			} `json:"meta"`
		}

		query := url.Values{"page": {strconv.Itoa(page)}, "per_page": {strconv.Itoa(perPage)}}

		err := c.get(ctx, "domains/"+url.PathEscape(name)+"/dns/records", query, &resp)

		switch {
		case errors.Is(err, errNotFound):
			return nil, fmt.Errorf("domainchief: records of %s: %w", name, provider.ErrZoneNotFound)
		case errors.Is(err, errNotHosted):
			return nil, fmt.Errorf("domainchief: records of %s: the domain does not use hosted DNS: %w", name, provider.ErrZoneNotFound)
		case err != nil:
			return nil, fmt.Errorf("domainchief: records of %s: %w", name, err)
		case resp.Data == nil || resp.Meta == nil:
			return nil, fmt.Errorf("domainchief: records of %s: page %d has no data or meta: %w", name, page, provider.ErrAPI)
		case resp.Meta.CurrentPage != page || resp.Meta.LastPage < page:
			return nil, fmt.Errorf("domainchief: records of %s: asked for page %d, got page %d of %d: %w",
				name, page, resp.Meta.CurrentPage, resp.Meta.LastPage, provider.ErrAPI)
		case resp.Meta.LastPage > maxPages:
			return nil, fmt.Errorf("domainchief: records of %s: more than %d pages: %w", name, maxPages, provider.ErrAPI)
		}

		for _, r := range *resp.Data {
			record, err := r.record(name)
			if errors.Is(err, errSkip) {
				continue
			}

			if err != nil {
				return nil, fmt.Errorf("domainchief: records of %s: record %q: %w: %w", name, r.ID, provider.ErrAPI, err)
			}

			records = append(records, record)
		}

		if page == resp.Meta.LastPage {
			return records, nil
		}
	}
}

// check returns an error for a Client that is not configured, and zone as
// the API names it.
func (c *Client) check(zone string) (string, error) {
	if c.HTTP == nil || c.Token == "" {
		return "", fmt.Errorf("domainchief: Client needs an HTTP client and a token: %w", provider.ErrInvalidInput)
	}

	name, err := provider.ZoneName(zone)
	if err != nil {
		return "", fmt.Errorf("domainchief: %w", err)
	}

	return name, nil
}

// Errors of get that each caller explains: a 404 answer, and a 409 answer,
// which the records end-point gives for a domain without hosted DNS.
var (
	errNotFound  = errors.New("not found")
	errNotHosted = errors.New("not hosted")
)

// get calls the API at path and decodes the JSON answer into v.
func (c *Client) get(ctx context.Context, path string, query url.Values, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL+path+"?"+query.Encode(), nil)
	if err != nil {
		return fmt.Errorf("%w: %w", provider.ErrAPI, err)
	}

	req.Header.Set("Authorization", "Bearer "+c.Token)

	code, body, err := send(c.HTTP, req)
	if err != nil {
		return err
	}

	if err := statusError(code, body); err != nil {
		return err
	}

	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("%w: answer is not valid JSON: %w", provider.ErrAPI, err)
	}

	return nil
}

// send sends req, asking for JSON, and returns the status code and body of
// the answer, bounded to maxBody bytes.
func send(hc HTTPClient, req *http.Request) (int, []byte, error) {
	req.Header.Set("Accept", "application/json")

	resp, err := hc.Do(req)
	if err != nil {
		// A *url.Error names the URL of the last request, which for a
		// refused redirect is the Location the server sent and can hold a
		// code or token. Only the URL of req is named.
		if ue, ok := errors.AsType[*url.Error](err); ok {
			err = ue.Err
		}

		return 0, nil, fmt.Errorf("%w: %s %s: %w", provider.ErrAPI, req.Method, req.URL, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return 0, nil, fmt.Errorf("%w: reading the answer: %w", provider.ErrAPI, err)
	}

	if len(body) > maxBody {
		return 0, nil, fmt.Errorf("%w: answer over %d bytes", provider.ErrAPI, maxBody)
	}

	return resp.StatusCode, body, nil
}

// statusError returns the error for an answer of the API with status
// code, or nil for 200 OK. A 403 in JSON is the API refusing the token,
// which lacks the scope or the domain; a 403 that is not JSON is Chief
// Tools' firewall blocking the request.
func statusError(code int, body []byte) error {
	var e struct {
		Message string `json:"message"`
	}

	isJSON := json.Unmarshal(body, &e) == nil

	switch {
	case code == http.StatusOK:
		return nil
	case code == http.StatusNotFound:
		return errNotFound
	case code == http.StatusConflict:
		return errNotHosted
	case code == http.StatusUnauthorized, code == http.StatusForbidden && isJSON:
		return fmt.Errorf("%w: status %d", provider.ErrUnauthorized, code)
	case code == http.StatusTooManyRequests:
		return provider.ErrRateLimited
	case isJSON && e.Message != "":
		return fmt.Errorf("%w: status %d: %q", provider.ErrAPI, code, shorten(e.Message))
	}

	return fmt.Errorf("%w: status %d", provider.ErrAPI, code)
}

// shorten cuts s to maxMessage bytes.
func shorten(s string) string {
	if len(s) > maxMessage {
		return s[:maxMessage] + "..."
	}

	return s
}
