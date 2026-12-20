package connect

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"golang.org/x/net/publicsuffix"

	"go.seamlessconnect.org/seamless/dc/apply"
	"go.seamlessconnect.org/seamless/dc/dnszone"
	"go.seamlessconnect.org/seamless/dc/signature"
	dctemplate "go.seamlessconnect.org/seamless/dc/template"
)

// errQuery means the query string of an apply request cannot be read.
var errQuery = errors.New("connect: invalid apply query")

// errCritical means an apply request needs an extension parameter that
// Seamless does not implement (draft-05 Section 8.3.2.2).
var errCritical = errors.New("connect: critical parameter not understood")

// parameters are the apply parameters that are not template variables
// (draft-05 Section 3, dc-predefined-param, and Section 8.3.1), in lower
// case. A template cannot name a variable after one.
var parameters = map[string]bool{
	"providerid": true, "serviceid": true, "domain": true, "host": true,
	"redirect_uri": true, "state": true, "providername": true,
	"servicename": true, "groupid": true, "sig": true, "key": true,
	"crit": true, "client_id": true, "response_type": true, "scope": true,
}

// request reads the apply request for domain from its raw query string,
// as queryDomain does: pairs separated by "&", names and values
// form-decoded. A name may appear once, so that what is applied is what
// the signature covers. host and groupId (comma-separated) are read, and
// the names that are not apply parameters are the template variables.
//
// crit lists parameters that must be understood. Seamless understands the
// parameters of draft-05 it acts on (see understood) and template
// variables, so a request that lists another parameter in crit, an
// extension ("dc." or "vnd.") among them, fails. A listed name that is not
// in the request is understood.
func (s *server) request(domain, raw string) (apply.Request, error) {
	req := apply.Request{
		Domain:   domain,
		Params:   map[string]string{},
		Query:    raw,
		Resolver: s.own.resolver,
	}

	seen := map[string]bool{}
	crit := ""

	for pair := range strings.SplitSeq(raw, "&") {
		if pair == "" {
			continue
		}

		rawName, rawValue, _ := strings.Cut(pair, "=")

		name, err := url.QueryUnescape(rawName)
		if err != nil {
			return apply.Request{}, fmt.Errorf("%w: a name is not escaped correctly", errQuery)
		}

		value, err := url.QueryUnescape(rawValue)
		if err != nil {
			return apply.Request{}, fmt.Errorf("%w: the value of %q is not escaped correctly", errQuery, name)
		}

		if seen[name] {
			return apply.Request{}, fmt.Errorf("%w: %q is given twice", errQuery, name)
		}

		seen[name] = true

		switch {
		case name == "crit":
			crit = value
		case name == "host":
			req.Host = value
		case name == "groupId":
			for id := range strings.SplitSeq(value, ",") {
				if id = strings.TrimSpace(id); id != "" {
					req.GroupIDs = append(req.GroupIDs, id)
				}
			}
		case !parameters[strings.ToLower(name)]:
			req.Params[name] = value
		}
	}

	if err := checkCrit(crit, seen); err != nil {
		return apply.Request{}, err
	}

	return req, nil
}

// understood reports whether Seamless acts on the apply parameter name, for
// crit: a template variable, or a parameter of the synchronous flow it
// implements, spelled as request reads it. It ignores providerName and
// serviceName, the parameters of the asynchronous flow, and other spellings
// of parameter names, such as Host.
func understood(name string) bool {
	switch name {
	case "domain", "host", "groupId", "redirect_uri", "state", "sig", "key", "crit":
		return true
	}

	return !parameters[strings.ToLower(name)] && !strings.HasPrefix(name, "dc.") && !strings.HasPrefix(name, "vnd.")
}

// checkCrit checks the crit list of a request with the parameters seen.
func checkCrit(crit string, seen map[string]bool) error {
	if !seen["crit"] {
		return nil
	}

	for name := range strings.SplitSeq(crit, ",") {
		switch {
		case name == "":
			return fmt.Errorf("%w: crit lists an empty name", errQuery)
		case !seen[name]:
		case !understood(name):
			return fmt.Errorf("%w: %q", errCritical, name)
		}
	}

	return nil
}

// signed reports whether the raw query string of an apply of t carries a
// valid signature of the service provider (draft-05 Section 8.3.2.1).
func (s *server) signed(ctx context.Context, t *dctemplate.Template, raw string) bool {
	if t.SyncPubKeyDomain == "" {
		return false
	}

	keys, err := dnszone.CanonicalName(t.SyncPubKeyDomain)

	return err == nil && signature.Verify(ctx, s.own.resolver, keys, raw) == nil
}

// back returns the URL that takes the user back to the service after an
// apply of t, read from the apply's raw query string, or "" when there is
// none Seamless may send them to. Signed says that the request carries a
// valid signature of the service provider.
//
// That is the request's redirect_uri: an https URL, or http while the
// service runs on the local machine. Seamless sends the user there only
// when the request is signed, or when the registered domain of the URL is
// in the template's syncRedirectDomain, so that it is no open redirect
// (draft-05 Section 8.3.5). Seamless has applied nothing, so
// the URL carries an error code, one of RFC 6749 Section 4.1.2.1, with a
// description for developers and the request's state (Section 8.3.6).
func (s *server) back(t *dctemplate.Template, raw string, signed bool, code, description string) string {
	q, err := url.ParseQuery(raw)
	if err != nil || q.Get("redirect_uri") == "" {
		return ""
	}

	u, err := url.Parse(q.Get("redirect_uri"))
	if err != nil {
		return ""
	}

	scheme := u.Scheme == "https" || u.Scheme == "http" && !s.secure
	if !scheme || u.Host == "" || u.User != nil || u.Fragment != "" || !redirectAllowed(t, u.Hostname(), signed) {
		return ""
	}

	params := url.Values{"error": {code}, "error_description": {description}}
	if state := q.Get("state"); state != "" {
		params.Set("state", state)
	}

	if u.RawQuery != "" {
		u.RawQuery += "&"
	}

	u.RawQuery += params.Encode()

	return u.String()
}

// redirectAllowed reports whether an apply of t may send the user to host:
// the request is signed, or the registered domain of host is in t's
// syncRedirectDomain.
func redirectAllowed(t *dctemplate.Template, host string, signed bool) bool {
	if signed {
		return true
	}

	registered, err := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(host))
	if err != nil {
		return false
	}

	for d := range strings.SplitSeq(t.SyncRedirectDomain, ",") {
		if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(d), "."), registered) {
			return true
		}
	}

	return false
}
