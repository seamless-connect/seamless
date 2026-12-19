package apply

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"go.seamlessconnect.org/seamless/dc/dnszone"
	"go.seamlessconnect.org/seamless/dc/template"
)

// redir adds the records of a REDIR301 or REDIR302 template record: the
// records of the provider's redirect servers, then the redirect itself.
// REDIR301 and REDIR302 are reserved in draft-05 (Section 12.2); their
// rules are those of the Domain Connect specification before it.
func (a *applier) redir(tr template.Record) error {
	if a.redirect == nil {
		return fmt.Errorf("%w: %s records", ErrUnsupported, tr.Type)
	}

	owner, err := a.host(tr)
	if err != nil {
		return err
	}

	target, err := a.substitute(tr.Target)
	if err != nil {
		return err
	}

	if !validRedirectURL(target) {
		return fmt.Errorf("%w: %s target %q (from %q) is not an http or https URL", ErrInvalidData, tr.Type, target, tr.Target)
	}

	for _, r := range a.redirect.Records {
		n, err := redirectServer(r, owner)
		if err != nil {
			return err
		}

		if err := a.place(n, template.Record{Type: n.Type}); err != nil {
			return err
		}
	}

	return a.place(newRecord(dnszone.Record{Name: owner, Type: tr.Type, Data: target}), tr)
}

// redirectServer returns the record r of the provider's redirect servers
// at owner.
func redirectServer(r dnszone.Record, owner string) (*record, error) {
	addr, err := netip.ParseAddr(r.Data)
	if r.Type != dnszone.TypeA && r.Type != dnszone.TypeAAAA || err != nil || addr.Zone() != "" || addr.Is4() != (r.Type == dnszone.TypeA) {
		return nil, fmt.Errorf("%w: redirect record %s %q is not an A or AAAA record", ErrInvalidData, r.Type, r.Data)
	}

	return newRecord(dnszone.Record{Name: owner, Type: r.Type, TTL: min(r.TTL, maxTTL), Data: addr.String()}), nil
}

// validRedirectURL reports whether s is an absolute http or https URL whose
// host is a domain name of at least two labels or an IP address, with no
// white space, control characters or malformed percent-escapes.
//
// A URL with user information is rejected: in a target such as
// "https://destination.example%suffix%", a suffix starting with "@" would
// make the fixed part user information and the rest the host.
func validRedirectURL(s string) bool {
	if strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) || !validEscapes(s) {
		return false
	}

	u, err := url.Parse(s)
	if err != nil || u.User != nil {
		return false
	}

	if scheme := strings.ToLower(u.Scheme); scheme != "http" && scheme != "https" {
		return false
	}

	if port := u.Port(); port != "" || strings.HasSuffix(u.Host, ":") {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || port[0] == '0' {
			return false
		}
	}

	host := u.Hostname()
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == ""
	}

	return dnszone.ValidDomainName(strings.ToLower(host))
}

// validEscapes reports whether every '%' in s starts a percent-escape of two
// hex digits. url.Parse leaves the query unchecked.
func validEscapes(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			continue
		}

		if i+2 >= len(s) || !isHex(s[i+1]) || !isHex(s[i+2]) {
			return false
		}

		i += 2
	}

	return true
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}
