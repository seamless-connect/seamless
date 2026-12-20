package provider_test

import (
	"context"
	"errors"
	"net"
	"reflect"
	"slices"
	"strings"
	"testing"

	"go.seamlessconnect.org/seamless/provider"
)

// resolver answers NS lookups from a map; a missing name does not exist and
// a nil list fails as a server failure does.
type resolver struct {
	records map[string][]string
	asked   []string
}

func (r *resolver) LookupNS(_ context.Context, name string) ([]*net.NS, error) {
	r.asked = append(r.asked, name)

	hosts, ok := r.records[name]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}

	if hosts == nil {
		return nil, &net.DNSError{Err: "server misbehaving", Name: name, IsTemporary: true}
	}

	ns := make([]*net.NS, 0, len(hosts))
	for _, h := range hosts {
		ns = append(ns, &net.NS{Host: h})
	}

	return ns, nil
}

func providers() []provider.Provider {
	return []provider.Provider{
		{ID: "one", Name: "One DNS", NameServers: []string{"dns-one.example"}},
		{ID: "two", Name: "Two DNS", NameServers: []string{"two.example", "ns.three.example"}},
	}
}

func TestDiscover(t *testing.T) {
	r := &resolver{records: map[string][]string{
		"example.com.":           {"NS2.DNS-ONE.example.", "ns1.dns-one.example.", "ns1.dns-one.example."},
		"example.net.":           {"two.example.", "a.ns.three.example."},
		"xn--bcher-kva.example.": {"ns1.dns-one.example."},
		"split.example.":         {"ns1.dns-one.example.", "ns1.two.example."},
		"unknown.example.":       {"ns1.elsewhere.example."},
		"partly.example.":        {"ns1.dns-one.example.", "ns1.elsewhere.example."},
		"lookalike.example.":     {"ns1.notdns-one.example."},
		"parent.example.":        {"three.example."},
		"empty.example.":         {},
		"failing.example.":       nil,
	}}

	reg, err := provider.NewRegistry(r, providers()...)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name, domain string
		provider     string
		servers      []string
		domainOut    string
		err          error
	}{
		{
			name: "one", domain: "Example.COM.", provider: "one",
			servers:   []string{"ns1.dns-one.example", "ns2.dns-one.example"},
			domainOut: "example.com",
		},
		{
			name: "two name-server domains", domain: "example.net", provider: "two",
			servers:   []string{"a.ns.three.example", "two.example"},
			domainOut: "example.net",
		},
		{
			name: "U-label", domain: "bücher.example", provider: "one",
			servers:   []string{"ns1.dns-one.example"},
			domainOut: "xn--bcher-kva.example",
		},
		{name: "split between providers", domain: "split.example", err: provider.ErrNoClaim},
		{name: "unknown provider", domain: "unknown.example", err: provider.ErrNoClaim},
		{name: "partly unknown", domain: "partly.example", err: provider.ErrNoClaim},
		{name: "look-alike name", domain: "lookalike.example", err: provider.ErrNoClaim},
		{name: "above a name-server domain", domain: "parent.example", err: provider.ErrNoClaim},
		{name: "no name servers", domain: "empty.example", err: provider.ErrNoClaim},
		{name: "no such domain", domain: "missing.example", err: provider.ErrNoClaim},
		{name: "lookup fails", domain: "failing.example", err: provider.ErrLookup},
		{name: "invalid domain", domain: "not a domain", err: provider.ErrInvalidInput},
		{name: "empty domain", domain: "", err: provider.ErrInvalidInput},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claim, err := reg.Discover(t.Context(), tt.domain)
			if tt.err != nil {
				if !errors.Is(err, tt.err) || claim != nil {
					t.Fatalf("got %v, %v; want error %v", claim, err, tt.err)
				}

				if !strings.HasPrefix(err.Error(), "provider: ") {
					t.Errorf("error %q does not start with the package name", err)
				}

				return
			}

			if err != nil {
				t.Fatal(err)
			}

			if claim.Provider.ID != tt.provider || claim.Domain != tt.domainOut || !reflect.DeepEqual(claim.NameServers, tt.servers) {
				t.Errorf("got %+v; want %s for %s with %v", claim, tt.provider, tt.domainOut, tt.servers)
			}
		})
	}
}

func TestDiscoverAsksFQDN(t *testing.T) {
	r := &resolver{records: map[string][]string{"example.com.": {"ns1.dns-one.example."}}}

	reg, err := provider.NewRegistry(r, providers()...)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := reg.Discover(t.Context(), "example.com"); err != nil {
		t.Fatal(err)
	}

	if want := []string{"example.com."}; !reflect.DeepEqual(r.asked, want) {
		t.Errorf("asked %v; want %v", r.asked, want)
	}
}

func TestRegistryCopies(t *testing.T) {
	r := &resolver{records: map[string][]string{"example.com.": {"ns1.dns-one.example."}}}
	ps := providers()

	reg, err := provider.NewRegistry(r, ps...)
	if err != nil {
		t.Fatal(err)
	}

	ps[0].NameServers[0] = "elsewhere.example"

	claim, err := reg.Discover(t.Context(), "example.com")
	if err != nil {
		t.Fatal(err)
	}

	claim.Provider.NameServers[0] = "elsewhere.example"

	claim, err = reg.Discover(t.Context(), "example.com")
	if err != nil {
		t.Fatal(err)
	}

	if claim.Provider.NameServers[0] != "dns-one.example" {
		t.Errorf("name servers changed to %v", claim.Provider.NameServers)
	}
}

func TestNewRegistry(t *testing.T) {
	ok := provider.Provider{ID: "one", Name: "One", NameServers: []string{"dns.example"}}

	tests := []struct {
		name      string
		resolver  provider.Resolver
		providers []provider.Provider
		err       bool
	}{
		{name: "none", resolver: &resolver{}},
		{name: "one", resolver: &resolver{}, providers: []provider.Provider{ok}},
		{name: "no resolver", providers: []provider.Provider{ok}, err: true},
		{name: "no ID", resolver: &resolver{}, providers: []provider.Provider{{Name: "One", NameServers: []string{"dns.example"}}}, err: true},
		{name: "upper-case ID", resolver: &resolver{}, providers: []provider.Provider{{ID: "One", Name: "One", NameServers: []string{"dns.example"}}}, err: true},
		{name: "ID with a dot", resolver: &resolver{}, providers: []provider.Provider{{ID: "one.two", Name: "One", NameServers: []string{"dns.example"}}}, err: true},
		{name: "ID with a space", resolver: &resolver{}, providers: []provider.Provider{{ID: "one two", Name: "One", NameServers: []string{"dns.example"}}}, err: true},
		{name: "ID with digits and a hyphen", resolver: &resolver{}, providers: []provider.Provider{{ID: "dns-1", Name: "One", NameServers: []string{"dns.example"}}}},
		{name: "ID with a leading hyphen", resolver: &resolver{}, providers: []provider.Provider{{ID: "-one", Name: "One", NameServers: []string{"dns.example"}}}, err: true},
		{name: "ID with a trailing hyphen", resolver: &resolver{}, providers: []provider.Provider{{ID: "one-", Name: "One", NameServers: []string{"dns.example"}}}, err: true},
		{name: "ID too long", resolver: &resolver{}, providers: []provider.Provider{{ID: strings.Repeat("a", 59), Name: "One", NameServers: []string{"dns.example"}}}, err: true},
		{name: "no name", resolver: &resolver{}, providers: []provider.Provider{{ID: "one", NameServers: []string{"dns.example"}}}, err: true},
		{name: "no name servers", resolver: &resolver{}, providers: []provider.Provider{{ID: "one", Name: "One"}}, err: true},
		{name: "invalid name-server domain", resolver: &resolver{}, providers: []provider.Provider{{ID: "one", Name: "One", NameServers: []string{"dns..example"}}}, err: true},
		{name: "upper-case name-server domain", resolver: &resolver{}, providers: []provider.Provider{{ID: "one", Name: "One", NameServers: []string{"DNS.example"}}}, err: true},
		{name: "trailing dot", resolver: &resolver{}, providers: []provider.Provider{{ID: "one", Name: "One", NameServers: []string{"dns.example."}}}, err: true},
		{name: "top-level domain", resolver: &resolver{}, providers: []provider.Provider{{ID: "one", Name: "One", NameServers: []string{"example"}}}, err: true},
		{
			name: "same ID", resolver: &resolver{},
			providers: []provider.Provider{ok, {ID: "one", Name: "Other", NameServers: []string{"other.example"}}},
			err:       true,
		},
		{
			name: "same name-server domain", resolver: &resolver{},
			providers: []provider.Provider{ok, {ID: "two", Name: "Two", NameServers: []string{"two.example", "dns.example"}}},
			err:       true,
		},
		{
			name: "name-server domain below another", resolver: &resolver{},
			providers: []provider.Provider{ok, {ID: "two", Name: "Two", NameServers: []string{"ns.dns.example"}}},
			err:       true,
		},
		{
			name: "name-server domain above another", resolver: &resolver{},
			providers: []provider.Provider{{ID: "two", Name: "Two", NameServers: []string{"ns.dns.example"}}, ok},
			err:       true,
		},
		{
			name: "names that only end alike", resolver: &resolver{},
			providers: []provider.Provider{ok, {ID: "two", Name: "Two", NameServers: []string{"xdns.example"}}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reg, err := provider.NewRegistry(tt.resolver, tt.providers...)
			if tt.err {
				if !errors.Is(err, provider.ErrInvalidInput) || reg != nil {
					t.Fatalf("got %v, %v; want ErrInvalidInput", reg, err)
				}

				return
			}

			if err != nil || reg == nil {
				t.Fatalf("got %v, %v", reg, err)
			}
		})
	}
}

func TestOwns(t *testing.T) {
	p := provider.Provider{ID: "one", Name: "One", NameServers: []string{"dns.example", "other.example"}}

	for ns, want := range map[string]bool{
		"dns.example":       true,
		"ns1.dns.example":   true,
		"NS1.DNS.Example.":  true,
		"a.b.other.example": true,
		"xdns.example":      false,
		"example":           false,
		"dns.example.net":   false,
		"":                  false,
	} {
		if got := p.Owns(ns); got != want {
			t.Errorf("Owns(%q) = %v; want %v", ns, got, want)
		}
	}
}

func TestZoneName(t *testing.T) {
	for in, want := range map[string]string{
		"Example.COM.":   "example.com",
		"bücher.example": "xn--bcher-kva.example",
	} {
		got, err := provider.ZoneName(in)
		if err != nil || got != want {
			t.Errorf("ZoneName(%q) = %q, %v; want %q", in, got, err, want)
		}
	}

	for _, in := range []string{"", ".", "a b.example", "-x.example"} {
		if _, err := provider.ZoneName(in); !errors.Is(err, provider.ErrInvalidInput) {
			t.Errorf("ZoneName(%q): got %v; want ErrInvalidInput", in, err)
		}
	}
}

func TestDiscoverTestDomains(t *testing.T) {
	for _, order := range []string{"short ID first", "long ID first"} {
		t.Run(order, func(t *testing.T) {
			ps := append(providers(), provider.Provider{ID: "one-two", Name: "One Two DNS", NameServers: []string{"one-two.example"}})
			if order == "long ID first" {
				slices.Reverse(ps)
			}

			r := &resolver{records: map[string][]string{
				"example.com.":             {"ns1.dns-one.example."},
				"sc-one.example.":          {"two.example."},
				"sc-unknown-test.example.": {"two.example."},
			}}

			base, err := provider.NewRegistry(r, ps...)
			if err != nil {
				t.Fatal(err)
			}

			reg := base.WithTestDomains()

			tests := []struct {
				domain, provider, domainOut string
				test                        bool
				err                         error
			}{
				{domain: "sc-one-test.example", provider: "one", domainOut: "sc-one-test.example", test: true},
				{domain: "SC-One-Test1.Example.", provider: "one", domainOut: "sc-one-test1.example", test: true},
				{domain: "sc-two-x.example", provider: "two", domainOut: "sc-two-x.example", test: true},
				{domain: "sc-one-two-x.example", provider: "one-two", domainOut: "sc-one-two-x.example", test: true},
				{domain: "sc-one-twox.example", provider: "one", domainOut: "sc-one-twox.example", test: true},
				{domain: "example.com", provider: "one", domainOut: "example.com"},
				{domain: "sc-one.example", provider: "two", domainOut: "sc-one.example"},
				{domain: "sc-unknown-test.example", provider: "two", domainOut: "sc-unknown-test.example"},
				{domain: "sc-onex-test.example", err: provider.ErrNoClaim},
				{domain: "one-test.example", err: provider.ErrNoClaim},
				{domain: "www.sc-one-test.example", err: provider.ErrNoClaim},
				{domain: "sc-one-.example", err: provider.ErrInvalidInput},
			}

			for _, tt := range tests {
				r.asked = nil

				claim, err := reg.Discover(t.Context(), tt.domain)
				if tt.err != nil {
					if !errors.Is(err, tt.err) || claim != nil {
						t.Errorf("%s: got %v, %v; want error %v", tt.domain, claim, err, tt.err)
					}

					continue
				}

				if err != nil {
					t.Errorf("%s: %v", tt.domain, err)

					continue
				}

				if claim.Provider.ID != tt.provider || claim.Domain != tt.domainOut || claim.TestDomain != tt.test {
					t.Errorf("%s: got %+v; want %s for %s, test domain %v", tt.domain, claim, tt.provider, tt.domainOut, tt.test)
				}

				if tt.test && (claim.NameServers != nil || r.asked != nil) {
					t.Errorf("%s: got name servers %v after asking %v; want no lookup", tt.domain, claim.NameServers, r.asked)
				}
			}

			if _, err := base.Discover(t.Context(), "sc-one-test.example"); !errors.Is(err, provider.ErrNoClaim) {
				t.Errorf("registry without test domains: got %v; want ErrNoClaim", err)
			}
		})
	}
}

func TestTestDomainCopies(t *testing.T) {
	reg, err := provider.NewRegistry(&resolver{}, providers()...)
	if err != nil {
		t.Fatal(err)
	}

	reg = reg.WithTestDomains()

	claim, err := reg.Discover(t.Context(), "sc-one-test.example")
	if err != nil {
		t.Fatal(err)
	}

	claim.Provider.NameServers[0] = "elsewhere.example"

	claim, err = reg.Discover(t.Context(), "sc-one-test.example")
	if err != nil {
		t.Fatal(err)
	}

	if claim.Provider.NameServers[0] != "dns-one.example" {
		t.Errorf("name servers changed to %v", claim.Provider.NameServers)
	}
}

func TestLongestIDTestDomain(t *testing.T) {
	id := strings.Repeat("a", 58)

	reg, err := provider.NewRegistry(&resolver{}, provider.Provider{ID: id, Name: "Long", NameServers: []string{"dns.example"}})
	if err != nil {
		t.Fatal(err)
	}

	claim, err := reg.WithTestDomains().Discover(t.Context(), "sc-"+id+"-x.example")
	if err != nil || claim.Provider.ID != id || !claim.TestDomain {
		t.Fatalf("got %+v, %v; want a test claim for the 58-character ID", claim, err)
	}
}
