package signature

import (
	"cmp"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// AssembleKey joins the key fragments published at one key name into key
// material: base64 DER without PEM armour (draft-05 Section 6.4).
//
// Each element of records is one TXT record with its character-strings
// concatenated. A record is a comma-separated list of p=<index>, d=<data>
// and the optional a=RS256 and t=x509. The d values are joined in ascending
// order of p, each with surrounding white space removed. Records without
// both p and d, and unknown fields, are ignored.
//
// It returns an error wrapping ErrKeyNotFound when no record holds a
// fragment, a record is not valid UTF-8, an index is not plain ASCII digits
// or appears twice, or a or t has another value. The key material itself is
// not checked; see ParsePublicKey.
func AssembleKey(records []string) (string, error) {
	var frags []fragment
	seen := map[uint64]bool{}

	for _, rec := range records {
		f, ok, err := parseFragment(rec)
		if err != nil {
			return "", fmt.Errorf("%w: %w", ErrKeyNotFound, err)
		}

		if !ok {
			continue
		}

		if seen[f.index] {
			return "", fmt.Errorf("%w: fragment index %d appears twice", ErrKeyNotFound, f.index)
		}

		seen[f.index] = true
		frags = append(frags, f)
	}

	if len(frags) == 0 {
		return "", fmt.Errorf("%w: no key fragments", ErrKeyNotFound)
	}

	slices.SortFunc(frags, func(a, b fragment) int { return cmp.Compare(a.index, b.index) })

	var b strings.Builder
	for _, f := range frags {
		b.WriteString(strings.TrimSpace(f.data))
	}

	return b.String(), nil
}

// fragment is one key record: its p index and d data.
type fragment struct {
	index uint64
	data  string
}

// parseFragment parses one key record. ok is false for a record without
// both p and d, which is ignored.
func parseFragment(rec string) (f fragment, ok bool, err error) {
	if !utf8.ValidString(rec) {
		return fragment{}, false, errors.New("key record is not valid UTF-8")
	}

	var hasIndex, hasData bool
	for field := range strings.SplitSeq(rec, ",") {
		name, value, isField := strings.Cut(field, "=")
		if !isField {
			continue // ignored like an unknown field
		}

		switch {
		case name == "p":
			f.index, err = parseIndex(value)
			if err != nil {
				return fragment{}, false, err
			}

			hasIndex = true
		case name == "d":
			f.data, hasData = value, true
		case name == "a" && value != "RS256":
			return fragment{}, false, fmt.Errorf("unsupported algorithm %q", value)
		case name == "t" && value != "x509":
			return fragment{}, false, fmt.Errorf("unsupported key type %q", value)
		}
	}

	return f, hasIndex && hasData, nil
}

// parseIndex parses a dc-frag-index: plain ASCII digits, no sign or space.
func parseIndex(s string) (uint64, error) {
	if s == "" {
		return 0, errors.New("empty fragment index")
	}

	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("fragment index %q is not plain digits", s)
		}
	}

	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("fragment index %q: %w", s, err)
	}

	return n, nil
}

// ParsePublicKey decodes key material from AssembleKey: base64 of a DER
// SubjectPublicKeyInfo holding an RSA key.
func ParsePublicKey(material string) (*rsa.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(material)
	if err != nil {
		return nil, fmt.Errorf("%w: key material is not base64: %w", ErrKeyNotFound, err)
	}

	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyNotFound, err)
	}

	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: key is %T, not RSA", ErrKeyNotFound, pub)
	}

	return rsaPub, nil
}

// FetchPublicKey reads the public key published at <key>.<syncPubKeyDomain>.
// key must be a dc-key-label (see ValidKeyLabel). The name is looked up as an
// absolute name, with a trailing dot, so a resolver never tries it under the
// host's search domains.
func FetchPublicKey(ctx context.Context, r Resolver, key, syncPubKeyDomain string) (*rsa.PublicKey, error) {
	if !ValidKeyLabel(key) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidKeyLabel, key)
	}

	name := key + "." + strings.TrimSuffix(syncPubKeyDomain, ".") + "."
	records, err := r.LookupTXT(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrKeyNotFound, name, err)
	}

	material, err := AssembleKey(records)
	if err != nil {
		return nil, fmt.Errorf("%w (at %s)", err, name)
	}

	pub, err := ParsePublicKey(material)
	if err != nil {
		return nil, fmt.Errorf("%w (at %s)", err, name)
	}

	return pub, nil
}

// ValidKeyLabel reports whether key is a dc-key-label (draft-05 Section 3):
// a single LDH label of 1 to 63 octets with no hyphen at either end
// (A-labels such as xn--... included), or an underscore label: "_" followed
// by 1 to 62 letters, digits or hyphens.
func ValidKeyLabel(key string) bool {
	if len(key) == 0 || len(key) > 63 {
		return false
	}

	if key[0] == '_' {
		return len(key) > 1 && allLDH(key[1:])
	}

	return allLDH(key) && key[0] != '-' && key[len(key)-1] != '-'
}

func allLDH(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}

	return true
}
