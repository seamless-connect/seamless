package spf

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// ErrUnmergeable is returned for an SPF record that rules cannot be merged
// into: one with "redirect=" or more than one "exp=", or a merge that would
// give two different "exp=".
var ErrUnmergeable = errors.New("spf: record cannot be merged")

// ParseRecord returns the terms of an SPF record after the version, as
// written. It returns an error for text that is not an SPF record and for
// an invalid term.
func ParseRecord(text string) ([]string, error) {
	if !IsRecord(text) {
		return nil, fmt.Errorf("%w: not an SPF record: %q", ErrInvalidTerm, text)
	}

	terms := Fields(text)[1:]
	for _, t := range terms {
		if _, err := ParseTerm(t); err != nil {
			return nil, err
		}
	}

	return terms, nil
}

// Record returns the SPF record with terms: the version and the terms,
// separated by single spaces.
func Record(terms []string) string {
	return strings.Join(append([]string{Version}, terms...), " ")
}

// Merge merges the terms rules into the terms of an existing record
// (draft-05 Section 6.2): the rules that are not there yet, in their order,
// then the existing terms in theirs. Terms are compared without regard to
// the case of names and of domains outside macros, and "+" is the same as no
// qualifier.
//
// A mechanism other than "all" that differs only in its qualifier is the
// same rule and is kept once, with the least restrictive qualifier: none or
// "+", then "?", "~" and "-". The term with that qualifier takes the place
// of the first of them. When nothing is added or changed, the result equals
// existing. The inputs are not changed.
func Merge(existing, rules []string) ([]string, error) {
	if err := mergeable(existing); err != nil {
		return nil, err
	}

	m := merger{keys: make(map[key]bool), rules: make(map[key]place)}
	m.existing = slices.Clone(existing)

	for i, t := range m.existing {
		k, err := termKey(t)
		if err != nil {
			return nil, err
		}

		m.keys[k] = true
		if r, ok := k.rule(); ok {
			if _, seen := m.rules[r]; !seen {
				m.rules[r] = place{existing: true, index: i}
			}
		}
	}

	for _, t := range rules {
		if err := m.add(t); err != nil {
			return nil, err
		}
	}

	merged := slices.Concat(m.added, m.existing)

	return merged, checkExp(merged, 1, "the merge would give two different exp=")
}

// merger holds the state of one Merge.
type merger struct {
	existing, added []string
	keys            map[key]bool
	// rules maps the rule of a mechanism to where it is.
	rules map[key]place
}

// place is a position in the existing or the added terms.
type place struct {
	existing bool
	index    int
}

// add merges one rule term.
func (m *merger) add(t string) error {
	k, err := termKey(t)
	if err != nil {
		return err
	}

	r, isRule := k.rule()
	if p, ok := m.rules[r]; isRule && ok {
		terms := m.added
		if p.existing {
			terms = m.existing
		}

		old, err := termKey(terms[p.index])
		if err != nil {
			return err
		}

		if rank(k.qualifier) < rank(old.qualifier) {
			terms[p.index] = t
		}

		return nil
	}

	if m.keys[k] {
		return nil
	}

	m.keys[k] = true
	if isRule {
		m.rules[r] = place{index: len(m.added)}
	}

	m.added = append(m.added, t)

	return nil
}

// mergeable returns an error for existing terms that rules cannot be
// merged into.
func mergeable(terms []string) error {
	for _, t := range terms {
		if p, err := ParseTerm(t); err == nil && p.Modifier() && p.Name == "redirect" {
			return fmt.Errorf("%w: it has redirect=", ErrUnmergeable)
		}
	}

	n := 0
	for _, t := range terms {
		if p, err := ParseTerm(t); err == nil && p.Modifier() && p.Name == "exp" {
			n++
		}
	}

	if n > 1 {
		return fmt.Errorf("%w: it has more than one exp=", ErrUnmergeable)
	}

	return nil
}

// checkExp returns an error if terms hold more than limit different exp=
// modifiers.
func checkExp(terms []string, limit int, why string) error {
	exps := make(map[key]bool)
	for _, t := range terms {
		if k, err := termKey(t); err == nil && k.sep == "=" && k.name == "exp" {
			exps[k] = true
		}
	}

	if len(exps) > limit {
		return fmt.Errorf("%w: %s", ErrUnmergeable, why)
	}

	return nil
}

// key is the form terms are compared in.
type key struct {
	qualifier, name, sep, value string
}

// termKey returns the comparison key of term: "+" is no qualifier, and the
// value is lowered outside macros, except for the value of a modifier other
// than redirect= and exp=, which is compared as written.
func termKey(term string) (key, error) {
	t, err := ParseTerm(term)
	if err != nil {
		return key{}, err
	}

	k := key{qualifier: t.Qualifier, name: t.Name, sep: t.Sep, value: t.Value}
	if k.qualifier == "+" {
		k.qualifier = ""
	}

	if !t.Modifier() || t.Name == "redirect" || t.Name == "exp" {
		k.value = lowerOutsideMacros(t.Value)
	}

	return k, nil
}

// rule returns the key of k without its qualifier, for a mechanism other
// than "all"; ok is false for other terms.
func (k key) rule() (r key, ok bool) {
	if k.sep == "=" || k.name == "all" {
		return key{}, false
	}

	k.qualifier = ""

	return k, true
}

// rank orders qualifiers from the least restrictive.
func rank(qualifier string) int {
	switch qualifier {
	case "?":
		return 1
	case "~":
		return 2
	case "-":
		return 3
	}

	return 0
}

// lowerOutsideMacros lowers s except inside %{...} macros, whose letters
// keep their case: an upper-case macro letter means URL encoding.
func lowerOutsideMacros(s string) string {
	var b strings.Builder
	for s != "" {
		i := strings.Index(s, "%{")
		if i < 0 {
			b.WriteString(strings.ToLower(s))
			break
		}

		b.WriteString(strings.ToLower(s[:i]))
		s = s[i:]

		j := strings.IndexByte(s, '}')
		if j < 0 {
			b.WriteString(strings.ToLower(s))
			break
		}

		b.WriteString(s[:j+1])
		s = s[j+1:]
	}

	return b.String()
}
