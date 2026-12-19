package dnszone

import (
	"slices"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
)

// MaxNameLen is the maximum length in octets of a domain name in A-label
// form, without the trailing dot.
const MaxNameLen = 253

// registration converts and checks U-labels by IDNA2008 without the UTS #46
// mapping (RFC 5891), so a label that is not already in the form IDNA2008
// allows, such as one with upper-case non-ASCII letters, is rejected.
var registration = idna.Registration

// NameOptions relax ValidRecordName.
type NameOptions struct {
	// Wildcard allows "*" as the leftmost label, or as the whole name.
	Wildcard bool
	// TrailingDot allows one trailing ".".
	TrailingDot bool
}

// ValidRecordName reports whether name is valid in a record name field of a
// template, such as host, pointsTo or an SRV target, before or after
// variable substitution (draft-05 Section 3, Section 6.2).
//
// The name is lowered first and every label is checked in turn: a label
// holding "_" may contain letters, digits, "_" and "-" with no hyphen at
// either end; any other label must be an LDH label, a valid "xn--" A-label
// or an IDNA2008 U-label. Labels are at most 63 octets and the name at most
// MaxNameLen, both in A-label form. A single label and an all-digit last
// label are allowed.
func ValidRecordName(name string, opts NameOptions) bool {
	if name == "" {
		return false
	}

	name = strings.ToLower(name)
	if opts.TrailingDot {
		name = strings.TrimSuffix(name, ".")
	}

	labels := strings.Split(name, ".")
	length := -1 // no dot before the first label

	if opts.Wildcard && labels[0] == "*" {
		labels = labels[1:]
		length += 2

		if len(labels) == 0 {
			return true
		}
	}

	for _, label := range labels {
		a, ok := recordLabel(label)
		if !ok {
			return false
		}

		length += 1 + len(a)
	}

	return length <= MaxNameLen
}

// ValidDomainName reports whether name is a domain-name (draft-05 Section 3):
// LDH labels, A-labels or IDNA2008 U-labels, no underscore, at least two
// labels, a last label that is not all digits, no trailing dot, labels of at
// most 63 octets and a name of at most MaxNameLen octets in A-label form.
// The name is not lowered: upper-case non-ASCII letters are rejected.
func ValidDomainName(name string) bool {
	labels, ok := domainLabels(name)
	if !ok || len(labels) < 2 || allDigits(labels[len(labels)-1]) {
		return false
	}

	return len(strings.Join(labels, ".")) <= MaxNameLen
}

// ValidUnderscoreLabel reports whether label is a dc-underscore-label
// (draft-05 Section 3, RFC 8552): "_" followed by 1 to 62 letters, digits or
// hyphens.
func ValidUnderscoreLabel(label string) bool {
	if len(label) < 2 || len(label) > 63 || label[0] != '_' {
		return false
	}

	for i := 1; i < len(label); i++ {
		if !isLetterDigit(label[i]) && label[i] != '-' {
			return false
		}
	}

	return true
}

// DomainNameALabels returns the labels of a domain-name in A-label form, or
// false when name is not a sequence of valid labels. See ValidDomainName.
func DomainNameALabels(name string) ([]string, bool) {
	return domainLabels(name)
}

// recordLabel returns the A-label form of one lowered record-name label.
func recordLabel(label string) (string, bool) {
	if strings.Contains(label, "_") {
		return label, underscoreContaining(label)
	}

	labels, ok := domainLabels(label)
	if !ok || len(labels) != 1 {
		return "", false
	}

	return labels[0], true
}

// underscoreContaining reports whether a label holding "_" is 1 to 63
// letters, digits, "_" and "-" with no hyphen at either end.
func underscoreContaining(label string) bool {
	if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}

	for i := range len(label) {
		if c := label[i]; !isLetterDigit(c) && c != '_' && c != '-' {
			return false
		}
	}

	return true
}

// domainLabels returns the A-label form of each label of name.
func domainLabels(name string) ([]string, bool) {
	if name == "" {
		return nil, false
	}

	parts := strings.Split(name, ".")
	out := make([]string, len(parts))
	for i, label := range parts {
		a, ok := domainLabel(label)
		if !ok {
			return nil, false
		}

		out[i] = a
	}

	return out, true
}

// domainLabel checks one label of a domain-name and returns its A-label.
func domainLabel(label string) (string, bool) {
	if label == "" {
		return "", false
	}

	if !isASCII(label) {
		a, err := registration.ToASCII(label)
		if err != nil || strings.Contains(a, ".") || len(a) > 63 || !idna2008Runes(label) {
			return "", false
		}

		return a, true
	}

	if !ldhLabel(label) {
		return "", false
	}

	if len(label) >= 4 && label[2:4] == "--" {
		// A reserved LDH label: only a valid A-label is allowed (RFC 5890).
		lower := strings.ToLower(label)
		if !strings.HasPrefix(lower, "xn--") {
			return "", false
		}

		u, err := registration.ToUnicode(lower)
		if err != nil {
			return "", false
		}

		if a, err := registration.ToASCII(u); err != nil || a != lower || !idna2008Runes(u) {
			return "", false
		}
	}

	return label, true
}

// ldhLabel reports whether label is 1 to 63 letters, digits and hyphens with
// no hyphen at either end.
func ldhLabel(label string) bool {
	if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}

	for i := range len(label) {
		if !isLetterDigit(label[i]) && label[i] != '-' {
			return false
		}
	}

	return true
}

func isLetterDigit(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || isDigit(c)
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}

	for i := range len(s) {
		if !isDigit(s[i]) {
			return false
		}
	}

	return true
}

// idna2008Runes reports whether every non-ASCII rune of a U-label may be in
// a label by IDNA2008 (RFC 5892 Section 2): a letter, mark or digit, or one
// of the listed exceptions, and not in an ignorable block or an Old Hangul
// Jamo. The UTS #46 tables that golang.org/x/net/idna uses also let through
// symbols IDNA2008 disallows, such as U+2603 (snowman) and U+2665 (heart),
// and do not apply the CONTEXTO rules, which idna2008Context does. The
// joiners U+200C and U+200D (CONTEXTJ) pass here: idna.Registration checks
// their context.
func idna2008Runes(label string) bool {
	for _, r := range label {
		switch {
		case r < 0x80 || r == 0x200C || r == 0x200D:
			continue
		case idna2008Exceptions[r]:
		case !unicode.In(r, unicode.Ll, unicode.Lu, unicode.Lo, unicode.Lm, unicode.Mn, unicode.Mc, unicode.Nd),
			unicode.Is(idna2008Disallowed, r):
			return false
		}

		if !idna2008Context(label, r) {
			return false
		}
	}

	return true
}

// idna2008Context applies the CONTEXTO rules of RFC 5892 Appendix A.3 to
// A.9 to a rune of a label. Other runes pass.
func idna2008Context(label string, r rune) bool {
	runes := []rune(label)

	switch r {
	case 0x00B7: // MIDDLE DOT: between two "l"
		for i, c := range runes {
			if c == r && (i == 0 || i == len(runes)-1 || runes[i-1] != 'l' || runes[i+1] != 'l') {
				return false
			}
		}
	case 0x0375: // GREEK LOWER NUMERAL SIGN: before a Greek rune
		for i, c := range runes {
			if c == r && (i == len(runes)-1 || !unicode.Is(unicode.Greek, runes[i+1])) {
				return false
			}
		}
	case 0x05F3, 0x05F4: // HEBREW GERESH, GERSHAYIM: after a Hebrew rune
		for i, c := range runes {
			if c == r && (i == 0 || !unicode.Is(unicode.Hebrew, runes[i-1])) {
				return false
			}
		}
	case 0x30FB: // KATAKANA MIDDLE DOT: in a label with Japanese
		return slices.ContainsFunc(runes, func(c rune) bool {
			return c != 0x30FB && unicode.In(c, unicode.Hiragana, unicode.Katakana, unicode.Han)
		})
	}

	switch {
	case r >= 0x0660 && r <= 0x0669: // ARABIC-INDIC DIGITS: not with extended ones
		return !strings.ContainsFunc(label, func(c rune) bool { return c >= 0x06F0 && c <= 0x06F9 })
	case r >= 0x06F0 && r <= 0x06F9:
		return !strings.ContainsFunc(label, func(c rune) bool { return c >= 0x0660 && c <= 0x0669 })
	}

	return true
}

// idna2008Exceptions are runes RFC 5892 Section 2.6 makes PVALID or
// CONTEXTO although their category would not.
var idna2008Exceptions = map[rune]bool{
	0x00DF: true, 0x03C2: true, 0x06FD: true, 0x06FE: true, 0x0F0B: true, 0x3007: true, // PVALID
	0x00B7: true, 0x0375: true, 0x05F3: true, 0x05F4: true, 0x30FB: true, // CONTEXTO
}

// idna2008Disallowed are runes DISALLOWED whatever their category: the
// exceptions of RFC 5892 Section 2.6, the IgnorableBlocks (Section 2.4) and
// the Old Hangul Jamo (Section 2.9).
var idna2008Disallowed = &unicode.RangeTable{
	R16: []unicode.Range16{
		{Lo: 0x0640, Hi: 0x0640, Stride: 1}, // ARABIC TATWEEL
		{Lo: 0x07FA, Hi: 0x07FA, Stride: 1}, // NKO LAJANYALAN
		{Lo: 0x1100, Hi: 0x11FF, Stride: 1}, // Hangul Jamo
		{Lo: 0x20D0, Hi: 0x20FF, Stride: 1}, // Combining Diacritical Marks for Symbols
		{Lo: 0x302E, Hi: 0x302F, Stride: 1}, // HANGUL SINGLE and DOUBLE DOT TONE MARK
		{Lo: 0x3031, Hi: 0x3035, Stride: 1}, // VERTICAL KANA REPEAT MARKs
		{Lo: 0x303B, Hi: 0x303B, Stride: 1}, // VERTICAL IDEOGRAPHIC ITERATION MARK
		{Lo: 0xA960, Hi: 0xA97F, Stride: 1}, // Hangul Jamo Extended-A
		{Lo: 0xD7B0, Hi: 0xD7FF, Stride: 1}, // Hangul Jamo Extended-B
	},
	R32: []unicode.Range32{
		{Lo: 0x1D100, Hi: 0x1D24F, Stride: 1}, // Musical Symbols, Ancient Greek Musical Notation
	},
}
