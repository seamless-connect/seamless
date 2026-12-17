package signature

import (
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"
)

// SignedQuery is a received query string split for verification.
type SignedQuery struct {
	// Data is the signed data: the query string minus the sig and key
	// parameters, exactly as received.
	Data string
	// Sig is the sig value as received (possibly percent-encoded), or ""
	// when absent.
	Sig string
	// Key is the percent-decoded key value, or "" when absent.
	Key string
}

// SplitQuery splits a received query string, without the leading '?', into
// the signed data and the sig and key values (draft-05 Section 8.3.4).
//
// Parameter names are compared after percent-decoding. The kept parameters
// are returned as received: nothing is decoded, re-encoded or reordered. A
// parameter without '=' is kept in the signed data. It returns an error
// wrapping ErrMalformedQuery when a name or the key value has a malformed
// percent-escape, or sig or key appears more than once.
func SplitQuery(rawQuery string) (SignedQuery, error) {
	var (
		q            SignedQuery
		kept         []string
		hasSig, hasK bool
	)

	for param := range strings.SplitSeq(rawQuery, "&") {
		rawName, value, ok := strings.Cut(param, "=")
		if !ok {
			kept = append(kept, param)
			continue
		}

		name, err := percentDecode(rawName)
		if err != nil {
			return SignedQuery{}, fmt.Errorf("%w: parameter name %q: %w", ErrMalformedQuery, rawName, err)
		}

		switch name {
		case "sig":
			if hasSig {
				return SignedQuery{}, fmt.Errorf("%w: sig given more than once", ErrMalformedQuery)
			}

			q.Sig, hasSig = value, true
		case "key":
			if hasK {
				return SignedQuery{}, fmt.Errorf("%w: key given more than once", ErrMalformedQuery)
			}

			key, err := percentDecode(value)
			if err != nil {
				return SignedQuery{}, fmt.Errorf("%w: key %q: %w", ErrMalformedQuery, value, err)
			}

			q.Key, hasK = key, true
		default:
			kept = append(kept, param)
		}
	}

	q.Data = strings.Join(kept, "&")
	return q, nil
}

// percentDecode decodes RFC 3986 percent-escapes into UTF-8. Unlike form
// decoding, '+' stays a literal plus.
func percentDecode(s string) (string, error) {
	if !strings.Contains(s, "%") {
		return s, nil
	}

	out, err := url.PathUnescape(s)
	if err != nil {
		return "", err
	}

	if !utf8.ValidString(out) {
		return "", fmt.Errorf("percent-decoded %q is not valid UTF-8", s)
	}

	return out, nil
}
