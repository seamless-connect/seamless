package apply

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"

	"go.seamlessconnect.org/seamless/dc/template"
)

// Limits of numeric record fields (draft-05 Section 6.2).
const (
	maxUint16 = 65535
	// maxTTL is the largest TTL (RFC 2181 Section 8). A larger TTL is
	// lowered to it.
	maxTTL = 2147483647
)

// number is the syntax of a numeric field after substitution (draft-05
// Section 3 dc-ttl-value): ASCII digits without a leading zero.
var number = regexp.MustCompile(`^(?:0|[1-9][0-9]*)$`)

// resolver substitutes the variables of template fields for one apply
// (draft-05 Section 9.2.2).
type resolver struct {
	domain string
	host   string // "" for the apex
	params map[string]string
}

// fqdn is the name the template is applied to: host.domain, or the domain.
func (r resolver) fqdn() string {
	if r.host == "" {
		return r.domain
	}

	return r.host + "." + r.domain
}

// substitute replaces the variables of s. Values are inserted as they are
// and never scanned for variables again.
func (r resolver) substitute(s string) (string, error) {
	tokens, err := template.Tokenize(s)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrTemplate, err)
	}

	var b strings.Builder
	for _, t := range tokens {
		if !t.Variable {
			b.WriteString(t.Text)
			continue
		}

		v, err := r.variable(t.Text)
		if err != nil {
			return "", err
		}

		b.WriteString(v)
	}

	return b.String(), nil
}

// variable returns the value of the variable name.
func (r resolver) variable(name string) (string, error) {
	switch name {
	case "fqdn":
		return r.fqdn(), nil
	case template.VarDomain:
		return r.domain, nil
	case template.VarHost:
		return r.host, nil
	}

	if v, ok := r.params[name]; ok {
		return v, nil
	}

	return "", fmt.Errorf("%w: %s", ErrMissingParameter, name)
}

// name resolves a host or name field to a name relative to the domain:
// "@" for the apex, a name without a trailing dot below the domain, or a
// name outside it with one. A name without a trailing dot in the template
// is relative to the host the template is applied to, "@" or "" is that
// host, and one with a trailing dot is absolute (draft-05 Section 6.2).
func (r resolver) name(s string) (string, error) {
	v, err := r.substitute(s)
	if err != nil {
		return "", err
	}

	if v == "" || v == "@" {
		if r.host != "" {
			return r.host, nil
		}

		return "@", nil
	}

	rest, wildcard := strings.CutPrefix(v, "*.")
	switch {
	case v == "*":
		rest, wildcard = "", true
	case wildcard && (rest == "" || rest == "@"):
		return "", fmt.Errorf("%w: invalid wildcard host %q", ErrInvalidData, v)
	}

	if !wildcard {
		return r.relative(v), nil
	}

	if rest = r.relative(rest); rest != "" && rest != "@" {
		return "*." + rest, nil
	}

	if r.host != "" {
		return "*." + r.host, nil
	}

	return "*", nil
}

// relative returns name relative to the domain; see name.
func (r resolver) relative(name string) string {
	switch suffix := "." + r.domain + "."; {
	case !strings.HasSuffix(name, "."):
		if r.host == "" {
			return name
		}

		if name == "" {
			return r.host
		}

		return name + "." + r.host
	case name == r.domain+".":
		return "@"
	case strings.HasSuffix(name, suffix):
		return strings.TrimSuffix(name, suffix)
	}

	return name
}

// absolute returns the fully qualified form of a name returned by name.
func (r resolver) absolute(name string) string {
	switch {
	case name == "@":
		return r.domain + "."
	case strings.HasSuffix(name, "."):
		return name
	}

	return name + "." + r.domain + "."
}

// target resolves a pointsTo or target field: "@" is the name the
// template is applied to.
func (r resolver) target(s string) (string, error) {
	v, err := r.substitute(s)
	if err != nil || v != "@" {
		return v, err
	}

	return r.fqdn(), nil
}

// number resolves a numeric field (ttl, priority, weight, port): digits,
// or a single variable whose value is digits (draft-05 Section 6.2). It
// returns an error for a value above limit.
func (r resolver) number(field, s string, limit uint64) (uint64, error) {
	text := s
	if strings.Contains(s, "%") {
		tokens, err := template.Tokenize(s)
		if err != nil {
			return 0, fmt.Errorf("%w: %w", ErrTemplate, err)
		}

		if len(tokens) != 1 || !tokens[0].Variable {
			return 0, fmt.Errorf("%w: %s %q is not a number or a single variable", ErrInvalidData, field, s)
		}

		if text, err = r.variable(tokens[0].Text); err != nil {
			return 0, err
		}
	}

	if !number.MatchString(text) {
		return 0, fmt.Errorf("%w: %s %q is not digits without a leading zero", ErrInvalidData, field, text)
	}

	n, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		// Only a value out of range gets here: it is above any limit.
		n = math.MaxUint64
	}

	if n > limit {
		return 0, fmt.Errorf("%w: %s %s is larger than %d", ErrInvalidData, field, text, limit)
	}

	return n, nil
}

// ttl resolves a TTL. A TTL above maxTTL is lowered to it.
func (r resolver) ttl(s string) (uint32, error) {
	n, err := r.number("ttl", s, math.MaxUint64)
	if err != nil {
		return 0, err
	}

	return uint32(min(n, maxTTL)), nil
}

// literal returns the text of a field written without variables, with
// "%%" read as "%", and false for a field with a variable.
func literal(s string) (string, bool, error) {
	tokens, err := template.Tokenize(s)
	if err != nil {
		return "", false, fmt.Errorf("%w: %w", ErrTemplate, err)
	}

	var b strings.Builder
	for _, t := range tokens {
		if t.Variable {
			return "", false, nil
		}

		b.WriteString(t.Text)
	}

	return b.String(), true, nil
}
