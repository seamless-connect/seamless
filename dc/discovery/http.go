package discovery

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

// The bounds of a client from NewHTTPClient.
const (
	dialTimeout    = 5 * time.Second
	headerTimeout  = 10 * time.Second
	requestTimeout = 20 * time.Second
	idleTimeout    = 30 * time.Second
	maxIdle        = 16
	maxHeaderBytes = 16 << 10
	maxRedirects   = 3
)

// NewHTTPClient returns an HTTP client for end-points named by untrusted
// records (draft-05 Section 11.2). It connects only to public unicast
// addresses, checked after name resolution so a name cannot point it
// inward; it uses no proxy; it follows at most three redirects, to https
// URLs only; and it bounds the connection, the response headers and the
// whole request in time. It keeps few idle connections, and not for long,
// since each discovery tends to reach a different host. Refused connections
// and redirects wrap ErrBlocked.
func NewHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: dialTimeout, Control: refuseInternal}

	return &http.Client{
		Transport: &http.Transport{
			DialContext:            dialer.DialContext,
			ForceAttemptHTTP2:      true,
			IdleConnTimeout:        idleTimeout,
			MaxIdleConns:           maxIdle,
			TLSHandshakeTimeout:    dialTimeout,
			ResponseHeaderTimeout:  headerTimeout,
			MaxResponseHeaderBytes: maxHeaderBytes,
		},
		CheckRedirect: checkRedirect,
		Timeout:       requestTimeout,
	}
}

// refuseInternal is a net.Dialer Control function that refuses addresses
// that are not public.
func refuseInternal(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: address %q", ErrBlocked, address)
	}

	if !public(ap.Addr()) {
		return fmt.Errorf("%w: %s is not a public address", ErrBlocked, ap.Addr())
	}

	return nil
}

// internal are the ranges outside the private, loopback, link-local,
// multicast and unspecified ones that public also refuses.
var internal = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // this network
	netip.MustParsePrefix("100.64.0.0/10"),  // shared address space (carrier-grade NAT)
	netip.MustParsePrefix("192.0.0.0/24"),   // IETF protocol assignments
	netip.MustParsePrefix("198.18.0.0/15"),  // benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),    // reserved, and the broadcast address
	netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64, which can reach any IPv4 address
	netip.MustParsePrefix("2002::/16"),      // 6to4, which can embed any IPv4 address
	netip.MustParsePrefix("2001::/32"),      // Teredo, likewise
	netip.MustParsePrefix("100::/64"),       // discard-only
}

// nat64 is the well-known NAT64 prefix (RFC 6052). Networks with only IPv6
// reach IPv4-only hosts through it, so it cannot simply be refused.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// public reports whether addr is a public unicast address. An IPv4 address
// mapped into IPv6 is judged as IPv4, and so is one under the well-known
// NAT64 prefix, which stands for the IPv4 address in its last 32 bits. An
// address with a zone is never public, and prefixes do not match it.
func public(addr netip.Addr) bool {
	if addr.Zone() != "" {
		return false
	}

	addr = addr.Unmap()
	if nat64.Contains(addr) {
		b := addr.As16()
		addr = netip.AddrFrom4([4]byte(b[12:]))
	}

	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}

	for _, p := range internal {
		if p.Contains(addr) {
			return false
		}
	}

	return true
}

// checkRedirect follows at most maxRedirects redirects, to https URLs only.
// via holds the requests made so far, the first of which was no redirect.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > maxRedirects {
		return fmt.Errorf("%w: more than %d redirects", ErrBlocked, maxRedirects)
	}

	if req.URL.Scheme != "https" {
		return fmt.Errorf("%w: redirect to %s, which is not https", ErrBlocked, req.URL.Redacted())
	}

	return nil
}
