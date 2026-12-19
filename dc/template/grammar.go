package template

import (
	"net/url"
	"strings"
	"unicode/utf8"

	"go.seamlessconnect.org/seamless/dc/dnszone"
)

// The grammar of draft-05 Section 3, for the values a template holds.

// validID reports whether v is a dc-id: 1 to 63 letters, digits, "-", "_"
// and ".". providerId, serviceId and groupId are dc-ids.
func validID(v any) bool {
	s, ok := v.(string)
	if !ok || s == "" || len(s) > 63 {
		return false
	}

	for i := range len(s) {
		if c := s[i]; !alnum(c) && c != '-' && c != '_' && c != '.' {
			return false
		}
	}

	return true
}

// validPropertyName reports whether v is a dc-template-property or
// dc-record-field name: letters and digits, or "vnd." followed by
// dot-separated runs of letters.
func validPropertyName(v any) bool {
	s, ok := v.(string)
	if !ok || s == "" {
		return false
	}

	if rest, vendor := strings.CutPrefix(s, "vnd."); vendor {
		for label := range strings.SplitSeq(rest, ".") {
			if label == "" || !allBytes(label, letter) {
				return false
			}
		}

		return true
	}

	return allBytes(s, alnum)
}

// validRecordType reports whether v is a dc-record-type: an upper-case type
// mnemonic, "A" or [A-Z][A-Z0-9-]*[A-Z0-9], that is not CLASS<n>; or the
// RFC 3597 form TYPE<n>. The check is case-sensitive.
func validRecordType(v any) bool {
	s, ok := v.(string)
	if !ok || s == "" {
		return false
	}

	if n, found := strings.CutPrefix(s, "TYPE"); found && n != "" && asciiDigits(n) {
		return true
	}

	if n, found := strings.CutPrefix(s, "CLASS"); found && n != "" && asciiDigits(n) {
		return false
	}

	if s == "A" {
		return true
	}

	upperOrDigit := func(c byte) bool { return c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' }

	return len(s) >= 2 && s[0] >= 'A' && s[0] <= 'Z' && upperOrDigit(s[len(s)-1]) &&
		allBytes(s, func(c byte) bool { return upperOrDigit(c) || c == '-' })
}

// assignableText reports whether v is a string of min to max Unicode
// Assignable code points (RFC 9839 Section 4.3): no surrogates or
// noncharacters, no control characters but TAB, LF and CR, and no DEL.
func assignableText(v any, minLen, maxLen int) bool {
	s, ok := v.(string)
	if !ok || !utf8.ValidString(s) {
		return false
	}

	n := utf8.RuneCountInString(s)
	if n < minLen || n > maxLen {
		return false
	}

	for _, r := range s {
		switch {
		case r < 0x20 && r != '\t' && r != '\n' && r != '\r',
			r >= 0x7f && r <= 0x9f,
			r >= 0xd800 && r <= 0xdfff,
			r >= 0xfdd0 && r <= 0xfdef,
			r&0xfffe == 0xfffe:
			return false
		}
	}

	return true
}

// httpsURL reports whether v is an absolute https URL with a valid host
// name or address (draft-05 Section 6.1, logoUrl). The scheme is compared
// without regard to case.
func httpsURL(v any) bool {
	s, ok := v.(string)
	if !ok || len(s) < 8 || !strings.EqualFold(s[:8], "https://") {
		return false
	}

	if strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return false
	}

	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}

	host := u.Hostname()
	if validAddress(host, true) || validAddress(host, false) {
		return true
	}

	return dnszone.ValidDomainName(strings.ToLower(host))
}

// validPubKeyDomain reports whether v is a dc-pubkey-domain, the value of
// syncPubKeyDomain: underscore labels, then a domain-name, at most 253
// octets in A-label form. It is lowered first, as host names are.
func validPubKeyDomain(v any) bool {
	s, ok := v.(string)
	if !ok {
		return false
	}

	labels := strings.Split(strings.ToLower(s), ".")

	n := 0
	for n < len(labels) && strings.HasPrefix(labels[n], "_") {
		if !dnszone.ValidUnderscoreLabel(labels[n]) {
			return false
		}

		n++
	}

	rest := strings.Join(labels[n:], ".")
	if !dnszone.ValidDomainName(rest) {
		return false
	}

	alabels, _ := dnszone.DomainNameALabels(rest)

	return len(strings.Join(append(labels[:n:n], alabels...), ".")) <= dnszone.MaxNameLen
}

// validHostList reports whether v is a dc-host-list, the value of
// syncRedirectDomain: domain-names separated by "," with only spaces
// around it. It is lowered first.
func validHostList(v any) bool {
	s, ok := v.(string)
	if !ok {
		return false
	}

	names := strings.Split(strings.ToLower(s), ",")
	for i, name := range names {
		if i > 0 {
			name = strings.TrimLeft(name, " ")
		}

		if i < len(names)-1 {
			name = strings.TrimRight(name, " ")
		}

		if !dnszone.ValidDomainName(name) {
			return false
		}
	}

	return true
}

// printableASCII reports whether s is one or more characters from space to
// "~".
func printableASCII(s string) bool {
	return s != "" && allBytes(s, func(c byte) bool { return c >= 0x20 && c <= 0x7e })
}

// ValidSRVProtocol reports whether s is a dc-srv-protocol: "_tcp", "_udp",
// "_sctp" or "_dccp", without regard to case.
func ValidSRVProtocol(s string) bool {
	switch strings.ToLower(s) {
	case "_tcp", "_udp", "_sctp", "_dccp":
		return true
	}

	return false
}

// ValidSRVService reports whether s is "_" and an RFC 6335 service name: 1
// to 15 letters, digits and hyphens, at least one letter, no hyphen at
// either end and no two in a row.
func ValidSRVService(s string) bool {
	name, ok := strings.CutPrefix(s, "_")
	if !ok || name == "" || len(name) > 15 || name[0] == '-' || name[len(name)-1] == '-' ||
		strings.Contains(name, "--") {
		return false
	}

	return allBytes(name, func(c byte) bool { return alnum(c) || c == '-' }) &&
		strings.IndexFunc(name, func(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }) >= 0
}

func letter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

func alnum(c byte) bool { return letter(c) || c >= '0' && c <= '9' }

func allBytes(s string, ok func(byte) bool) bool {
	for i := range len(s) {
		if !ok(s[i]) {
			return false
		}
	}

	return true
}
