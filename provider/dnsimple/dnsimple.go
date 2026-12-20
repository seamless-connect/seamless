// Package dnsimple is the driver for DNSimple, through its API v2
// (https://developer.dnsimple.com/v2/).
//
// [Provider] describes DNSimple for a [provider.Registry]. [OAuth] gets an
// access token for the user's account, and a [Client] calls the API for
// that account with it. For now the Client reads: it checks that the
// account holds a zone and lists the zone's records. [Driver] puts them
// together for one sign-in.
package dnsimple

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"go.seamlessconnect.org/seamless/dc/dnszone"
	"go.seamlessconnect.org/seamless/provider"
)

// Base URLs of the API and of the web application, where users authorize
// OAuth applications.
const (
	productionURL    = "https://api.dnsimple.com/v2/"
	sandboxURL       = "https://api.sandbox.dnsimple.com/v2/"
	productionAppURL = "https://app.dnsimple.com/"
	sandboxAppURL    = "https://app.sandbox.dnsimple.com/"
)

// apiURL returns the base URL of the production or the sandbox API.
func apiURL(sandbox bool) string {
	if sandbox {
		return sandboxURL
	}

	return productionURL
}

const (
	// perPage is the most records the API returns per page.
	perPage = 100
	// maxPages bounds a zone listing at 10,000 records.
	maxPages = 100
	// maxBody bounds a response body. A page of 100 records is about
	// 30 KB.
	maxBody = 1 << 20
	// maxMessage bounds the error message of the API quoted in errors.
	maxMessage = 200
)

// Provider returns the description of DNSimple. Its name servers are
// ns1.dnsimple-edge.com, ns2.dnsimple-edge.net, ns3.dnsimple-edge.io and
// ns4.dnsimple-edge.org, and the older ns1 to ns4.dnsimple.com, which still
// answer (https://support.dnsimple.com/articles/dnsimple-nameservers/).
// Vanity name servers, named in the customer's own domain, are not covered.
func Provider() provider.Provider {
	return provider.Provider{
		ID:   "dnsimple",
		Name: "DNSimple",
		NameServers: []string{
			"dnsimple-edge.com",
			"dnsimple-edge.io",
			"dnsimple-edge.net",
			"dnsimple-edge.org",
			"dnsimple.com",
		},
	}
}

// HTTPClient sends HTTP requests. An *http.Client implements it. Requests
// carry the access token, so the client must not follow redirects: use one
// from [NewHTTPClient].
type HTTPClient interface {
	Do(req *http.Request) (*http.Response, error)
}

// errRedirect is returned by a client from NewHTTPClient for a redirect.
var errRedirect = errors.New("dnsimple: redirect not followed")

// NewHTTPClient returns an HTTP client for the API. It follows no
// redirects, so the access token goes nowhere but the API, and it bounds
// each request to 30 seconds.
func NewHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errRedirect
		},
	}
}

// Client calls the DNSimple API for one account. HTTP, Token and Account
// are required.
type Client struct {
	// HTTP sends the requests. It must not follow redirects; see
	// [NewHTTPClient].
	HTTP HTTPClient
	// Token is the OAuth access token or account token.
	Token string
	// Account is the numeric ID of the account, which DNSimple returns
	// with an OAuth access token.
	Account string
	// Sandbox sends requests to the sandbox API instead of production.
	Sandbox bool
}

// CheckZone returns nil when the account holds zone as an active primary
// zone, so Seamless can change its records. Otherwise it returns an error
// wrapping provider.ErrZoneNotFound, or another error of package provider
// when the API call fails.
func (c *Client) CheckZone(ctx context.Context, zone string) error {
	name, err := c.check(zone)
	if err != nil {
		return err
	}

	var resp struct {
		Data struct {
			Name      string `json:"name"`
			Active    bool   `json:"active"`
			Secondary bool   `json:"secondary"`
		} `json:"data"`
	}

	err = c.get(ctx, "zones/"+url.PathEscape(name), nil, &resp)

	switch {
	case errors.Is(err, errNotFound):
		return fmt.Errorf("dnsimple: zone %s: %w", name, provider.ErrZoneNotFound)
	case err != nil:
		return fmt.Errorf("dnsimple: zone %s: %w", name, err)
	case !strings.EqualFold(resp.Data.Name, name):
		return fmt.Errorf("dnsimple: zone %s: answered for zone %q: %w", name, resp.Data.Name, provider.ErrAPI)
	case resp.Data.Secondary:
		return fmt.Errorf("dnsimple: zone %s is a secondary zone: %w", name, provider.ErrZoneNotFound)
	case !resp.Data.Active:
		return fmt.Errorf("dnsimple: zone %s is not active: %w", name, provider.ErrZoneNotFound)
	}

	return nil
}

// Records returns every record of zone, including the SOA and NS records
// that DNSimple manages itself.
func (c *Client) Records(ctx context.Context, zone string) ([]dnszone.Record, error) {
	name, err := c.check(zone)
	if err != nil {
		return nil, err
	}

	var records []dnszone.Record

	for page := 1; ; page++ {
		var resp struct {
			Data       *[]apiRecord `json:"data"`
			Pagination *struct {
				CurrentPage int `json:"current_page"`
				TotalPages  int `json:"total_pages"`
			} `json:"pagination"`
		}

		query := url.Values{"page": {strconv.Itoa(page)}, "per_page": {strconv.Itoa(perPage)}}

		err := c.get(ctx, "zones/"+url.PathEscape(name)+"/records", query, &resp)
		if errors.Is(err, errNotFound) {
			return nil, fmt.Errorf("dnsimple: records of %s: %w", name, provider.ErrZoneNotFound)
		}

		if err != nil {
			return nil, fmt.Errorf("dnsimple: records of %s: %w", name, err)
		}

		switch {
		case resp.Data == nil || resp.Pagination == nil:
			return nil, fmt.Errorf("dnsimple: records of %s: page %d has no data or pagination: %w", name, page, provider.ErrAPI)
		case resp.Pagination.CurrentPage != page || resp.Pagination.TotalPages < page:
			return nil, fmt.Errorf("dnsimple: records of %s: asked for page %d, got page %d of %d: %w",
				name, page, resp.Pagination.CurrentPage, resp.Pagination.TotalPages, provider.ErrAPI)
		case resp.Pagination.TotalPages > maxPages:
			return nil, fmt.Errorf("dnsimple: records of %s: more than %d pages: %w", name, maxPages, provider.ErrAPI)
		}

		for _, r := range *resp.Data {
			record, err := r.record(name)
			if err != nil {
				return nil, fmt.Errorf("dnsimple: records of %s: record %d: %w: %w", name, r.ID, provider.ErrAPI, err)
			}

			records = append(records, record)
		}

		if page == resp.Pagination.TotalPages {
			return records, nil
		}
	}
}

// check returns an error for a Client that is not configured, and zone as
// the API names it.
func (c *Client) check(zone string) (string, error) {
	switch {
	case c.HTTP == nil:
		return "", fmt.Errorf("dnsimple: no HTTP client: %w", provider.ErrInvalidInput)
	case c.Token == "":
		return "", fmt.Errorf("dnsimple: no token: %w", provider.ErrInvalidInput)
	case !numeric(c.Account):
		return "", fmt.Errorf("dnsimple: account %q is not an account ID: %w", c.Account, provider.ErrInvalidInput)
	}

	name, err := provider.ZoneName(zone)
	if err != nil {
		return "", fmt.Errorf("dnsimple: %w", err)
	}

	return name, nil
}

// numeric reports whether s is a non-empty run of ASCII digits.
func numeric(s string) bool {
	return s != "" && digits(s)
}

// errNotFound is returned by get for a 404 answer, which each caller
// explains.
var errNotFound = errors.New("not found")

// get calls the API at path below the account and decodes the JSON answer
// into v.
func (c *Client) get(ctx context.Context, path string, query url.Values, v any) error {
	u := apiURL(c.Sandbox) + c.Account + "/" + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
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

// statusError returns the error for an answer with status code, or nil for
// 200 OK.
func statusError(code int, body []byte) error {
	switch code {
	case http.StatusOK:
		return nil
	case http.StatusNotFound:
		return errNotFound
	case http.StatusUnauthorized:
		return provider.ErrUnauthorized
	case http.StatusTooManyRequests:
		return provider.ErrRateLimited
	}

	var e struct {
		Message string `json:"message"`
	}

	if json.Unmarshal(body, &e) == nil && e.Message != "" {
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
