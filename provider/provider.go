// Package provider holds what Seamless knows about the DNS providers it has
// drivers for, and finds which of them serves a domain.
//
// This is how Seamless offers Domain Connect for a provider that has none of
// its own. A [Registry] looks up the name servers of a domain and answers
// with the one provider whose name servers they are. A domain with a
// _domainconnect record has a provider of its own, and that record wins:
// callers run discovery of the record first and use the Registry only when
// the domain has none.
//
// A claim says where a domain's name servers are, not who can change its
// records. It stays probable until the provider's API, called with the
// user's credentials, shows the zone in their account.
//
// For testing against a provider's sandbox, where zones are not delegated, a
// Registry made with [Registry.WithTestDomains] also claims test domains by
// their name alone: the first label of "sc-dnsimple-test1.example" names the
// provider "dnsimple".
//
// The drivers are in the packages below this one, one per provider.
package provider

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"

	"go.seamlessconnect.org/seamless/dc/dnszone"
)

// Errors returned by this package and by the drivers, to be tested with
// [errors.Is].
var (
	// ErrInvalidInput is returned for a domain that is not valid and for a
	// Registry that is not configured correctly.
	ErrInvalidInput = errors.New("provider: invalid input")
	// ErrNoClaim means no provider claims the domain: it has no name
	// servers, or they are not all at one provider Seamless knows.
	ErrNoClaim = errors.New("provider: no provider claims the domain")
	// ErrLookup is returned when the name-server lookup fails for another
	// reason than the domain not existing.
	ErrLookup = errors.New("provider: lookup failed")
	// ErrUnauthorized means the provider refused the credentials: they are
	// wrong, expired or revoked.
	ErrUnauthorized = errors.New("provider: credentials refused")
	// ErrZoneNotFound means the account does not hold the zone.
	ErrZoneNotFound = errors.New("provider: zone not found in the account")
	// ErrRateLimited means the provider asked us to slow down.
	ErrRateLimited = errors.New("provider: rate limited")
	// ErrAPI is returned when the provider's API cannot be reached,
	// answers with an unexpected status, or returns data that is not valid.
	ErrAPI = errors.New("provider: API request failed")
)

// Provider describes a DNS provider that Seamless has a driver for.
type Provider struct {
	// ID identifies the provider: stable, at most 58 lower-case letters,
	// digits and hyphens, starting and ending with a letter or digit, such
	// as "dnsimple". It then fits in a test domain's first label.
	ID string
	// Name is the name to display, such as "DNSimple".
	Name string
	// NameServers are the domains the provider's name servers are named
	// in, in lower case without a trailing dot. A name server belongs to
	// the provider when its name is one of them or below one:
	// "example.net" covers "ns1.example.net".
	NameServers []string
}

// Owns reports whether the name server ns belongs to p. ns may be in any
// case and have a trailing dot.
func (p *Provider) Owns(ns string) bool {
	ns = strings.ToLower(strings.TrimSuffix(ns, "."))

	for _, d := range p.NameServers {
		if ns == d || strings.HasSuffix(ns, "."+d) {
			return true
		}
	}

	return false
}

// Resolver looks up name servers. A *net.Resolver can be used directly.
type Resolver interface {
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
}

// Registry finds the provider of a domain among those it knows. Make one
// with [NewRegistry].
type Registry struct {
	resolver    Resolver
	providers   []Provider
	testDomains bool
}

// NewRegistry returns a Registry of providers that looks up name servers
// through resolver. It refuses a provider without an ID, name or name
// servers, an ID that is not as [Provider.ID] describes, a name-server domain that is not valid or is a top-level
// domain, and two providers with
// the same ID or with name-server domains that overlap, since a domain
// could then have two providers.
func NewRegistry(resolver Resolver, providers ...Provider) (*Registry, error) {
	if resolver == nil {
		return nil, fmt.Errorf("%w: no resolver", ErrInvalidInput)
	}

	providers = slices.Clone(providers)
	for i, p := range providers {
		if err := check(p); err != nil {
			return nil, err
		}

		providers[i].NameServers = slices.Clone(p.NameServers)

		for _, q := range providers[:i] {
			if err := overlap(p, q); err != nil {
				return nil, err
			}
		}
	}

	return &Registry{resolver: resolver, providers: providers}, nil
}

// check reports an error for a provider that is not described fully.
func check(p Provider) error {
	switch {
	case !validID(p.ID):
		return fmt.Errorf("%w: provider ID %q is not up to %d lower-case letters, digits and inner hyphens", ErrInvalidInput, p.ID, maxIDLen)
	case p.Name == "":
		return fmt.Errorf("%w: provider %s has no name", ErrInvalidInput, p.ID)
	case len(p.NameServers) == 0:
		return fmt.Errorf("%w: provider %s has no name servers", ErrInvalidInput, p.ID)
	}

	for _, d := range p.NameServers {
		if d != strings.ToLower(d) || !dnszone.ValidDomainName(d) {
			return fmt.Errorf("%w: provider %s: name-server domain %q is not a lower-case domain name", ErrInvalidInput, p.ID, d)
		}
	}

	return nil
}

// maxIDLen is the longest provider ID that fits in a test domain's first
// label of at most 63 octets, with the prefix, a hyphen and one character.
const maxIDLen = 63 - len(TestDomainPrefix) - 2

// validID reports whether id is as [Provider.ID] describes.
func validID(id string) bool {
	return id != "" && len(id) <= maxIDLen &&
		strings.Trim(id, "abcdefghijklmnopqrstuvwxyz0123456789-") == "" &&
		id[0] != '-' && id[len(id)-1] != '-'
}

// overlap reports an error when p and q could both own a name server.
func overlap(p, q Provider) error {
	if p.ID == q.ID {
		return fmt.Errorf("%w: provider %s is listed twice", ErrInvalidInput, p.ID)
	}

	for _, d := range p.NameServers {
		for _, e := range q.NameServers {
			if p.Owns(e) || q.Owns(d) {
				return fmt.Errorf("%w: providers %s and %s both own name servers in %s", ErrInvalidInput, q.ID, p.ID, d)
			}
		}
	}

	return nil
}

// TestDomainPrefix starts the first label of a test domain. The provider ID
// and a hyphen follow it, then at least one more character:
// "sc-dnsimple-test1".
const TestDomainPrefix = "sc-"

// WithTestDomains returns a copy of r that also claims test domains: a
// domain whose first label is [TestDomainPrefix], the ID of a provider of r,
// a hyphen and more is claimed by that provider, without a name-server
// lookup. When two IDs fit, as "one" and "one-two" do for
// "sc-one-two-x.example", the longer one wins. Any other domain is
// discovered as usual.
//
// It is meant for staging and local testing against a provider's sandbox,
// whose zones are not delegated. Never use it in production: a real domain
// can have a name like a test domain, and would be sent to the wrong
// provider.
func (r *Registry) WithTestDomains() *Registry {
	c := *r
	c.testDomains = true

	return &c
}

// Claim is the provider whose name servers a domain is delegated to, or,
// for a test domain, the provider its name names. Either way it says where
// the zone probably is, not that the user may change it.
type Claim struct {
	// Domain is the zone apex, in lower-case A-label form.
	Domain string
	// Provider is the provider that claims the domain.
	Provider Provider
	// NameServers are the domain's name servers, in lower case without a
	// trailing dot, sorted. They are empty for a test domain.
	NameServers []string
	// TestDomain reports that the domain is a test domain, claimed by its
	// name instead of its name servers; see [Registry.WithTestDomains].
	TestDomain bool
}

// Discover returns the provider that claims domain. domain is the zone
// apex, the name the user owns; it may be in U-label form and have a
// trailing dot.
//
// A provider claims a domain when every name server of the domain belongs
// to it. A domain whose name servers are split between providers, or are at
// a provider the Registry does not know, has no claim: Seamless cannot tell
// which copy of the zone is the one to change.
//
// A Registry made with [Registry.WithTestDomains] claims a test domain for
// the provider its name names, whatever its name servers are.
func (r *Registry) Discover(ctx context.Context, domain string) (*Claim, error) {
	name, err := ZoneName(domain)
	if err != nil {
		return nil, err
	}

	if p, ok := r.testProvider(name); ok {
		p.NameServers = slices.Clone(p.NameServers)

		return &Claim{Domain: name, Provider: p, TestDomain: true}, nil
	}

	servers, err := r.nameServers(ctx, name)
	if err != nil {
		return nil, err
	}

	for _, p := range r.providers {
		if ownsAll(&p, servers) {
			p.NameServers = slices.Clone(p.NameServers)

			return &Claim{Domain: name, Provider: p, NameServers: servers}, nil
		}
	}

	return nil, fmt.Errorf("%w %s: name servers %s", ErrNoClaim, name, strings.Join(servers, ", "))
}

// testProvider returns the provider whose test domain name is, when r
// claims test domains.
func (r *Registry) testProvider(name string) (Provider, bool) {
	if !r.testDomains {
		return Provider{}, false
	}

	rest, ok := strings.CutPrefix(name, TestDomainPrefix)
	if !ok {
		return Provider{}, false
	}

	// An ID has no dots, so a match ends in the first label.
	var found Provider

	for _, p := range r.providers {
		if strings.HasPrefix(rest, p.ID+"-") && len(p.ID) > len(found.ID) {
			found = p
		}
	}

	return found, found.ID != ""
}

// nameServers returns the name servers of the zone name, in lower case
// without a trailing dot, sorted and without duplicates.
func (r *Registry) nameServers(ctx context.Context, name string) ([]string, error) {
	records, err := r.resolver.LookupNS(ctx, name+".")
	if dnsErr, ok := errors.AsType[*net.DNSError](err); ok && dnsErr.IsNotFound {
		return nil, fmt.Errorf("%w %s: it has no name servers", ErrNoClaim, name)
	}

	if err != nil {
		return nil, fmt.Errorf("%w: name servers of %s: %w", ErrLookup, name, err)
	}

	servers := make([]string, 0, len(records))
	for _, ns := range records {
		servers = append(servers, strings.ToLower(strings.TrimSuffix(ns.Host, ".")))
	}

	slices.Sort(servers)
	servers = slices.Compact(servers)

	if len(servers) == 0 {
		return nil, fmt.Errorf("%w %s: it has no name servers", ErrNoClaim, name)
	}

	return servers, nil
}

// ownsAll reports whether every name server belongs to p.
func ownsAll(p *Provider, servers []string) bool {
	for _, ns := range servers {
		if !p.Owns(ns) {
			return false
		}
	}

	return true
}

// ZoneName returns domain in lower-case A-label form, without a trailing
// dot, as drivers send zone names to the providers. It returns an error
// wrapping ErrInvalidInput for a name that is not a domain name.
func ZoneName(domain string) (string, error) {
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
