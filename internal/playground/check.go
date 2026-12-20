package playground

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"go.seamlessconnect.org/seamless/dc/discovery"
	"go.seamlessconnect.org/seamless/dc/dnszone"
)

// NSResolver looks up name servers. A *net.Resolver implements it.
type NSResolver interface {
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
}

// checkTimeout bounds the lookups of one check. It stays under the 15
// seconds a load balancer in front may allow a response.
const checkTimeout = 12 * time.Second

// Limits on what a check shows of what it finds.
const (
	maxRecords = 5   // values of the _domainconnect record, besides the one used
	maxShown   = 200 // characters of one value
)

// check is the checker's form and, once a domain is checked, its result.
type check struct {
	// Input is the domain as typed.
	Input string
	// Problem says why Input cannot be checked.
	Problem string
	// Result is the result for a valid Input.
	Result *result
}

// result is what a check found for a domain.
type result struct {
	// Domain is the zone apex checked, in lower-case A-label form.
	Domain string
	// Outcome is the overall finding, one of the outcome constants.
	Outcome string
	// Records are the values of the _domainconnect record: the first
	// maxRecords, and the one used.
	Records []record
	// Settings are the provider's settings, if discovery found them.
	Settings *discovery.Settings
	// SettingsURL is the settings end-point that answered.
	SettingsURL string
	// NameServers compares the domain's name servers with the provider's.
	NameServers nameServers
	// Async reports whether the settings name an asynchronous flow.
	Async bool
}

// record is one value of the _domainconnect record.
type record struct {
	Value string
	// Used marks the value the settings came from.
	Used bool
}

// The outcomes of a check.
const (
	outcomeReady    = "ready"     // Domain Connect with the synchronous flow
	outcomeNoSync   = "no-sync"   // Domain Connect without the synchronous flow
	outcomeNoRecord = "no-record" // no valid _domainconnect record
	outcomeZone     = "zone"      // the provider does not hold the zone
	outcomeCrit     = "crit"      // the settings need a property Seamless does not understand
	outcomeEndpoint = "endpoint"  // the settings could not be fetched or were not valid
	outcomeLookup   = "lookup"    // the DNS lookup failed
)

// nameServers compares the name servers of a domain with the ones its
// provider lists.
type nameServers struct {
	// Domain are the name servers the domain is delegated to, in lower
	// case without the trailing dot. Empty if the lookup failed.
	Domain []string
	// Match is "match" when the provider lists the same set, "differ" when
	// it lists another, and "" when either is unknown.
	Match string
}

func (s *server) checker(w http.ResponseWriter, r *http.Request) {
	input := r.URL.Query().Get("domain")
	if strings.TrimSpace(input) == "" {
		s.render(w, r, http.StatusOK, "checker.html", page{Title: "Domain checker", Tab: "checker", Check: &check{}})

		return
	}

	c := &check{Input: input}

	domain, ok := zoneName(input)
	if !ok {
		c.Problem = "Enter a domain name, such as example.com."
		note(r, slog.String("outcome", "invalid input"))
		s.render(w, r, http.StatusBadRequest, "checker.html", page{Title: "Domain checker", Tab: "checker", NoIndex: true, Check: c})

		return
	}

	c.Result = s.check(r.Context(), domain)
	note(r, slog.String("outcome", c.Result.Outcome))
	s.render(w, r, http.StatusOK, "checker.html", page{Title: "Domain checker", Tab: "checker", NoIndex: true, Check: c})
}

// zoneName returns the zone apex in input, in lower-case A-label form. It
// accepts a URL and a trailing dot, since people paste those.
func zoneName(input string) (string, bool) {
	name := strings.TrimSpace(input)
	if _, rest, ok := strings.Cut(name, "://"); ok {
		name = rest
	}

	if i := strings.IndexAny(name, "/?#"); i >= 0 {
		name = name[:i]
	}

	canonical, err := dnszone.CanonicalName(name)
	if err != nil {
		return "", false
	}

	name = strings.TrimSuffix(canonical, ".")

	return name, dnszone.ValidDomainName(name)
}

// check looks up domain: its _domainconnect record, its provider's settings
// and its name servers, at the same time.
func (s *server) check(ctx context.Context, domain string) *result {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()

	var (
		wg       sync.WaitGroup
		records  []string
		settings *discovery.Settings
		err      error
		ns       []string
	)

	wg.Go(func() { records = s.records(ctx, domain) })
	wg.Go(func() { settings, err = s.discovery.Discover(ctx, domain) })
	wg.Go(func() { ns = s.nameServers(ctx, domain) })
	wg.Wait()

	res := &result{Domain: domain, Outcome: outcome(settings, err), Settings: settings}

	used := ""
	if settings != nil {
		used = settings.Record
	}

	res.Records = shown(records, used)

	if settings != nil {
		res.SettingsURL = "https://" + settings.Record + "/v2/" + domain + "/settings"
		res.NameServers = compare(ns, settings.NameServers)
		res.Async = offered(settings.Extensions["urlAsyncUX"])
	} else {
		res.NameServers = nameServers{Domain: ns}
	}

	return res
}

// shown returns the record values to show: the first maxRecords, and the
// one the settings came from, used, wherever it is.
func shown(values []string, used string) []record {
	var out []record

	marked := false
	for i, v := range values {
		isUsed := !marked && used != "" && v == used
		if i >= maxRecords && !isUsed {
			continue
		}

		marked = marked || isUsed
		out = append(out, record{Value: shorten(v), Used: isUsed})
	}

	return out
}

// offered reports whether a URL property such as urlAsyncUX names a URL.
func offered(raw json.RawMessage) bool {
	var url string

	return json.Unmarshal(raw, &url) == nil && url != ""
}

// CurlCommand returns the curl command that fetches the settings, with the
// URL quoted for a POSIX shell: the record, part of the URL, is not ours.
func (r *result) CurlCommand() string {
	return "curl '" + strings.ReplaceAll(r.SettingsURL, "'", `'\''`) + "'"
}

// records returns the values of the _domainconnect record of domain, valid
// or not, so the page can show what is there. Discovery looks the record up
// again and checks it.
func (s *server) records(ctx context.Context, domain string) []string {
	values, err := s.discovery.Resolver.LookupTXT(ctx, "_domainconnect."+domain+".")
	if err != nil {
		return nil
	}

	return values
}

// nameServers returns the name servers domain is delegated to, or nil.
func (s *server) nameServers(ctx context.Context, domain string) []string {
	if s.ns == nil {
		return nil
	}

	found, err := s.ns.LookupNS(ctx, domain+".")
	if err != nil {
		return nil
	}

	var hosts []string
	for _, ns := range found {
		hosts = append(hosts, normalHost(ns.Host))
	}

	slices.Sort(hosts)

	return slices.Compact(hosts)
}

// compare compares the domain's name servers with the provider's.
func compare(domain, provider []string) nameServers {
	ns := nameServers{Domain: domain}
	if len(domain) == 0 || len(provider) == 0 {
		return ns
	}

	listed := make([]string, 0, len(provider))
	for _, h := range provider {
		listed = append(listed, normalHost(h))
	}

	slices.Sort(listed)
	listed = slices.Compact(listed)

	ns.Match = "differ"
	if slices.Equal(domain, listed) {
		ns.Match = "match"
	}

	return ns
}

func normalHost(h string) string {
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

// outcome returns the overall finding of a discovery.
func outcome(s *discovery.Settings, err error) string {
	switch {
	case err == nil && s.URLSyncUX != "":
		return outcomeReady
	case err == nil:
		return outcomeNoSync
	case errors.Is(err, discovery.ErrNoRecord):
		return outcomeNoRecord
	case errors.Is(err, discovery.ErrLookup):
		return outcomeLookup
	case allZoneNotFound(err):
		return outcomeZone
	case errors.Is(err, discovery.ErrUnsupported):
		return outcomeCrit
	default:
		return outcomeEndpoint
	}
}

// allZoneNotFound reports whether every end-point Discover tried said it
// does not hold the zone.
func allZoneNotFound(err error) bool {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		for _, e := range joined.Unwrap() {
			if !allZoneNotFound(e) {
				return false
			}
		}

		return true
	}

	return errors.Is(err, discovery.ErrZoneNotFound)
}

// shorten cuts v to maxShown characters.
func shorten(v string) string {
	if utf8.RuneCountInString(v) <= maxShown {
		return v
	}

	return string([]rune(v)[:maxShown]) + "…"
}
