// Package spf parses SPF records and terms (RFC 7208) as Domain Connect
// needs them: to validate the spfRules of an SPFM template record and to
// merge them into an existing SPF record (draft-05 Section 6.2).
//
// The check is light, by design: a term must be a known mechanism or a
// modifier with a non-empty argument and valid macro syntax. Addresses, CIDR
// lengths and domain names are not checked further.
package spf

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// Version is the version term that starts every SPF record.
const Version = "v=spf1"

// ErrInvalidTerm is wrapped by every error about a term or rule list.
var ErrInvalidTerm = errors.New("spf: invalid term")

// Term is one parsed SPF term.
type Term struct {
	// Qualifier is "" or one of "+", "-", "~" and "?". Modifiers have none.
	Qualifier string
	// Name is the mechanism or modifier name in lower case.
	Name string
	// Sep is "" (no argument), ":" or "/" for a mechanism and "=" for a
	// modifier.
	Sep string
	// Value is the argument after Sep, as written.
	Value string
}

// Modifier reports whether t is a modifier (name=value), not a mechanism.
func (t Term) Modifier() bool { return t.Sep == "=" }

var mechanisms = map[string]bool{
	"all": true, "include": true, "a": true, "mx": true,
	"ptr": true, "ip4": true, "ip6": true, "exists": true,
}

// Macro letters (RFC 7208 Section 7.2); c, r and t only in exp=.
const (
	macroLetters    = "slodiphv"
	expMacroLetters = "slodiphvcrt"
)

// IsRecord reports whether TXT text is an SPF record: "v=spf1", or text that
// starts with "v=spf1 ", compared without regard to case (RFC 7208 Section
// 4.5).
func IsRecord(text string) bool {
	n := len(Version)
	if len(text) < n || !strings.EqualFold(text[:n], Version) {
		return false
	}

	return len(text) == n || text[n] == ' '
}

// ParseTerm parses one SPF term without white space, such as
// "-include:_spf.example.net", "a/24" or "exp=explain.%{d}". The version
// "v=spf1" is not a term.
func ParseTerm(term string) (Term, error) {
	t, rest, ok := splitTerm(term)
	if !ok {
		return Term{}, invalid(term, "not a mechanism or modifier")
	}

	if t.Sep == "=" {
		return t, checkModifier(term, t)
	}

	if !mechanisms[t.Name] {
		return Term{}, invalid(term, "unknown mechanism")
	}

	return t, checkMechanism(term, t, rest)
}

// ParseRules parses the spfRules of an SPFM template record: one or more
// terms separated by white space. The version, "all" and "redirect=" are
// not allowed: the record they are merged into has its own.
func ParseRules(rules string) ([]Term, error) {
	fields := Fields(rules)
	if len(fields) == 0 {
		return nil, fmt.Errorf("%w: spfRules has no term", ErrInvalidTerm)
	}

	terms := make([]Term, len(fields))
	for i, f := range fields {
		t, err := ParseTerm(f)
		if err != nil {
			return nil, err
		}

		switch {
		case t.Name == "all" && !t.Modifier():
			return nil, invalid(f, `spfRules must not hold "all"`)
		case t.Name == "redirect" && t.Modifier():
			return nil, invalid(f, `spfRules must not hold "redirect="`)
		}

		terms[i] = t
	}

	return terms, nil
}

// Fields splits SPF text into terms at white space: what Python's
// str.split() takes as white space, so the result matches the reference.
// That is unicode.IsSpace and the separators U+001C to U+001F.
func Fields(text string) []string {
	return strings.FieldsFunc(text, func(r rune) bool {
		return unicode.IsSpace(r) || r >= 0x1C && r <= 0x1F
	})
}

// splitTerm splits a term into qualifier, name, separator and value. rest is
// everything after the name.
func splitTerm(term string) (t Term, rest string, ok bool) {
	s := term
	if s != "" && strings.ContainsRune("+-~?", rune(s[0])) {
		t.Qualifier, s = s[:1], s[1:]
	}

	n := 0
	for n < len(s) && nameChar(s[n], n == 0) {
		n++
	}

	if n == 0 {
		return Term{}, "", false
	}

	t.Name, rest = strings.ToLower(s[:n]), s[n:]
	if rest != "" {
		t.Sep, t.Value = rest[:1], rest[1:]
	}

	return t, rest, true
}

// nameChar reports whether c can be at this place of a name: a letter
// first, then letters, digits, "-", "_" and ".".
func nameChar(c byte, first bool) bool {
	letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
	if first {
		return letter
	}

	return letter || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.'
}

func checkModifier(term string, t Term) error {
	if t.Qualifier != "" {
		return invalid(term, "a modifier takes no qualifier")
	}

	if t.Name == "v" {
		return invalid(term, "the version is not a term")
	}

	letters := macroLetters
	if t.Name == "exp" {
		letters = expMacroLetters
	}

	return checkMacroString(term, t.Value, letters)
}

func checkMechanism(term string, t Term, rest string) error {
	switch t.Name {
	case "all":
		if rest != "" {
			return invalid(term, `"all" takes no argument`)
		}
	case "include", "exists":
		if t.Sep != ":" {
			return invalid(term, "a domain-spec is required")
		}

		return checkMacroString(term, t.Value, macroLetters)
	case "ip4", "ip6":
		if t.Sep != ":" {
			return invalid(term, "an address is required")
		}

		return checkVisible(term, t.Value)
	case "ptr":
		if t.Sep == ":" {
			return checkMacroString(term, t.Value, macroLetters)
		}

		if rest != "" {
			return invalid(term, "invalid argument")
		}
	default: // a, mx: [":" domain-spec] [dual-cidr-length]
		return checkAOrMX(term, t, rest)
	}

	return nil
}

func checkAOrMX(term string, t Term, rest string) error {
	var cidr string

	switch {
	case t.Sep == ":":
		var domain string
		domain, cidr = splitCIDR(t.Value)

		if err := checkMacroString(term, domain, macroLetters); err != nil {
			return err
		}
	case t.Sep == "/":
		cidr = rest
	case rest != "":
		return invalid(term, "invalid argument")
	}

	if cidr != "" {
		return checkVisible(term, cidr[1:])
	}

	return nil
}

// splitCIDR splits "domain-spec/cidr" at the first "/" outside a %{...}
// macro.
func splitCIDR(value string) (domain, cidr string) {
	inMacro := false
	for i := range len(value) {
		switch c := value[i]; {
		case c == '{' && i > 0 && value[i-1] == '%':
			inMacro = true
		case c == '}':
			inMacro = false
		case c == '/' && !inMacro:
			return value[:i], value[i:]
		}
	}

	return value, ""
}

// checkMacroString checks a non-empty macro-string (RFC 7208 Section 7.1):
// visible ASCII, with every "%" starting "%%", "%_", "%-" or a
// %{letter digits [r] delimiters} expansion.
func checkMacroString(term, value, letters string) error {
	if value == "" {
		return invalid(term, "empty argument")
	}

	for i := 0; i < len(value); {
		c := value[i]
		if c != '%' {
			if c < 0x21 || c > 0x7e {
				return invalid(term, fmt.Sprintf("invalid character %q", c))
			}

			i++
			continue
		}

		n, letter, ok := macroExpand(value[i:])
		if !ok {
			return invalid(term, "invalid macro")
		}

		if letter != 0 && !strings.ContainsRune(letters, rune(lower(letter))) {
			return invalid(term, fmt.Sprintf("invalid macro letter %q", letter))
		}

		i += n
	}

	return nil
}

// macroExpand reads the macro at the start of s, which starts with "%". It
// returns its length and, for a %{...} expansion, its letter.
func macroExpand(s string) (n int, letter byte, ok bool) {
	if len(s) < 2 {
		return 0, 0, false
	}

	switch s[1] {
	case '%', '_', '-':
		return 2, 0, true
	case '{':
	default:
		return 0, 0, false
	}

	i := 2
	if i >= len(s) || !isLetter(s[i]) {
		return 0, 0, false
	}

	letter = s[i]
	i++

	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}

	if i < len(s) && (s[i] == 'r' || s[i] == 'R') {
		i++
	}

	for i < len(s) && strings.IndexByte(".-+,/_=", s[i]) >= 0 {
		i++
	}

	if i >= len(s) || s[i] != '}' {
		return 0, 0, false
	}

	return i + 1, letter, true
}

// checkVisible checks a non-empty argument of visible ASCII.
func checkVisible(term, value string) error {
	if value == "" {
		return invalid(term, "empty argument")
	}

	for i := range len(value) {
		if value[i] < 0x21 || value[i] > 0x7e {
			return invalid(term, "invalid character")
		}
	}

	return nil
}

func invalid(term, why string) error {
	return fmt.Errorf("%w %q: %s", ErrInvalidTerm, term, why)
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}

	return c
}
