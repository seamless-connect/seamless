package discovery

import (
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"go.seamlessconnect.org/seamless/dc/dnszone"
)

// validPrefix reports whether s is a valid value of the _domainconnect
// record (draft-05 Section 7.1): an authority and an optional path that,
// with "https://" before and "/v2" after, form a URL. It has no scheme,
// query or fragment.
func validPrefix(s string) bool {
	authority, _, _ := strings.Cut(s, "/")
	if authority == "" || strings.ContainsAny(s, "?#") {
		return false
	}

	return validHTTPS("https://" + s + "/v2")
}

// validURLPrefix reports whether s is a valid urlSyncUX or urlAPI value
// (draft-05 Section 7.2): an https URI with an authority and no query or
// fragment. The scheme is compared without regard to case.
func validURLPrefix(s string) bool {
	if len(s) < 8 || !strings.EqualFold(s[:8], "https://") || strings.ContainsAny(s, "?#") {
		return false
	}

	return validHTTPS(s)
}

// validHTTPS reports whether s, which starts with an eight-octet scheme and
// separator such as "https://", is a URL whose authority is a host name or
// an address and an optional port, with no user information, and whose path
// has only the characters RFC 3986 allows in it. The callers check the
// scheme.
func validHTTPS(s string) bool {
	for i := range len(s) {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return false
		}
	}

	if _, path, _ := strings.Cut(s[8:], "/"); strings.ContainsFunc(path, notPathChar) {
		return false
	}

	u, err := url.Parse(s)
	if err != nil || u.User != nil || !validPort(u) {
		return false
	}

	return validHost(u.Hostname())
}

// validPort reports whether the port of u, if given, is a decimal number
// from 1 to 65535 without leading zeros.
func validPort(u *url.URL) bool {
	port := u.Port()
	if port == "" {
		return !strings.HasSuffix(u.Host, ":")
	}

	n, err := strconv.ParseUint(port, 10, 16)

	return err == nil && n != 0 && port[0] != '0'
}

// notPathChar reports whether r may not appear in a URI path (RFC 3986
// Section 3.3): a path holds unreserved characters, percent-encodings,
// sub-delims, ":", "@" and "/".
func notPathChar(r rune) bool {
	alnum := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'

	return !alnum && !strings.ContainsRune("-._~%!$&'()*+,;=:@/", r)
}

// validHost reports whether host is a domain name, which may be absolute,
// or an IP address without a zone.
func validHost(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == ""
	}

	return dnszone.ValidDomainName(strings.ToLower(strings.TrimSuffix(host, ".")))
}
