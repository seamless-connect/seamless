// Package discovery finds the DNS provider of a domain and its Domain
// Connect settings, as a Service Provider does before it links to the
// provider (draft-05 Section 7). It also asks a provider whether it supports
// a template (draft-05 Section 8.2).
//
// Discovery reads the _domainconnect TXT record of the zone and calls the
// settings end-point it names. Whoever controls the zone controls that
// record, so both are untrusted input (draft-05 Section 11.2): records and
// responses are checked, responses are bounded in size, and
// [NewHTTPClient] refuses internal addresses and limits redirects.
package discovery

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"go.seamlessconnect.org/seamless/dc/dnszone"
)

// Resolver looks up TXT records. The character-strings of each record are
// concatenated, as [net.Resolver.LookupTXT] does, so a *net.Resolver can be
// used directly.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// HTTPClient sends HTTP requests. An *http.Client implements it; use one
// from [NewHTTPClient] unless the caller enforces its own limits.
type HTTPClient interface {
	Do(req *http.Request) (*http.Response, error)
}

// Errors returned by this package, to be tested with [errors.Is].
var (
	// ErrInvalidInput is returned for a domain or template identifier that
	// is not valid, and for a Client without a Resolver or HTTP client.
	ErrInvalidInput = errors.New("discovery: invalid input")
	// ErrNoRecord means the domain has no valid _domainconnect record: its
	// DNS provider does not offer Domain Connect for it.
	ErrNoRecord = errors.New("discovery: no _domainconnect record")
	// ErrLookup is returned when the DNS lookup of the record fails for
	// another reason than the name not existing.
	ErrLookup = errors.New("discovery: lookup failed")
	// ErrZoneNotFound means the settings end-point answered 404: the DNS
	// provider the record names does not hold the zone.
	ErrZoneNotFound = errors.New("discovery: zone not found at the DNS provider")
	// ErrEndpoint is returned when an end-point cannot be reached, answers
	// with an unexpected status, or returns settings that are not valid.
	ErrEndpoint = errors.New("discovery: end-point failed")
	// ErrUnsupported means the settings list a property in crit that the
	// Client does not understand (draft-05 Section 7.2.1).
	ErrUnsupported = errors.New("discovery: critical property not understood")
	// ErrBlocked is returned by a client from [NewHTTPClient] for a
	// connection to an internal address or a redirect it does not follow.
	ErrBlocked = errors.New("discovery: request blocked")
)

// maxBody is the largest response body read from an end-point, and
// maxAttempts the most settings end-points one Discover call tries.
const (
	maxBody     = 64 << 10
	maxAttempts = 3
)

// Client discovers DNS providers. Resolver and HTTP are required.
type Client struct {
	// Resolver looks up the _domainconnect record.
	Resolver Resolver
	// HTTP calls the end-points.
	HTTP HTTPClient
	// Understood names the settings properties the caller processes beyond
	// those of draft-05. A settings response whose crit lists a property
	// that is present, not defined by draft-05 and not named here is
	// rejected with ErrUnsupported.
	Understood []string
}

// Discover returns the Domain Connect settings of domain at its DNS
// provider. domain is the zone apex, the name the user owns: discovery
// works on the zone apex only (draft-05 Section 7.2). It may be given in
// U-label form and with a trailing dot.
//
// When the record has several valid values, up to three are tried in turn
// until one gives valid settings. Otherwise the errors of all are returned.
// Each try is bounded by the HTTP client; ctx bounds the whole call. When
// ctx has a deadline, each try gets an even share of the time left, so one
// that hangs does not leave the next none.
func (c *Client) Discover(ctx context.Context, domain string) (*Settings, error) {
	if c.Resolver == nil || c.HTTP == nil {
		return nil, fmt.Errorf("%w: a Client needs a Resolver and an HTTP client", ErrInvalidInput)
	}

	name, err := zoneName(domain)
	if err != nil {
		return nil, err
	}

	prefixes, err := c.prefixes(ctx, name)
	if err != nil {
		return nil, err
	}

	var errs []error
	attempts := prefixes[:min(len(prefixes), maxAttempts)]
	for i, prefix := range attempts {
		s, err := c.attempt(ctx, len(attempts)-i, prefix, name)
		if err == nil {
			return s, nil
		}

		errs = append(errs, err)
	}

	return nil, errors.Join(errs...)
}

// attempt fetches the settings at prefix with its share of ctx's time,
// left tries being left in all.
func (c *Client) attempt(ctx context.Context, left int, prefix, name string) (*Settings, error) {
	if deadline, ok := ctx.Deadline(); ok && left > 1 {
		var cancel context.CancelFunc

		ctx, cancel = context.WithTimeout(ctx, time.Until(deadline)/time.Duration(left))
		defer cancel()
	}

	return c.settings(ctx, prefix, name)
}

// zoneName returns domain in lower-case A-label form, without a trailing
// dot.
func zoneName(domain string) (string, error) {
	canonical, err := dnszone.CanonicalName(domain)
	if err != nil {
		return "", fmt.Errorf("%w: domain %q: %w", ErrInvalidInput, domain, err)
	}

	name := strings.TrimSuffix(canonical, ".")
	if !dnszone.ValidDomainName(name) {
		return "", fmt.Errorf("%w: domain %q is not a domain name", ErrInvalidInput, domain)
	}

	return name, nil
}

// prefixes returns the valid values of the _domainconnect record of the
// zone name, without duplicates.
func (c *Client) prefixes(ctx context.Context, name string) ([]string, error) {
	records, err := c.Resolver.LookupTXT(ctx, "_domainconnect."+name+".")
	if dnsErr, ok := errors.AsType[*net.DNSError](err); ok && dnsErr.IsNotFound {
		return nil, fmt.Errorf("%w for %s", ErrNoRecord, name)
	}

	if err != nil {
		return nil, fmt.Errorf("%w: _domainconnect.%s: %w", ErrLookup, name, err)
	}

	var prefixes []string
	for _, r := range records {
		if validPrefix(r) && !slices.Contains(prefixes, r) {
			prefixes = append(prefixes, r)
		}
	}

	if len(prefixes) == 0 {
		return nil, fmt.Errorf("%w for %s: none of %d records is valid", ErrNoRecord, name, len(records))
	}

	return prefixes, nil
}

// get calls url and returns the status code and, for a 2xx status, the
// body of at most maxBody bytes.
func (c *Client) get(ctx context.Context, url string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %w", ErrEndpoint, err)
	}

	req.Header.Set("Accept", "application/json")

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %w", ErrEndpoint, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return resp.StatusCode, nil, nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %s: %w", ErrEndpoint, url, err)
	}

	if len(body) > maxBody {
		return 0, nil, fmt.Errorf("%w: %s: response over %d bytes", ErrEndpoint, url, maxBody)
	}

	return resp.StatusCode, body, nil
}
