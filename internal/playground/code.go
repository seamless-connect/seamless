package playground

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
)

// token is a piece of a code line with its syntax class: "k" for a key,
// "s" for a string, "n" for another value, "" for punctuation.
type token struct {
	Class string
	Text  string
}

// SettingsJSON returns the settings as indented JSON lines, split into
// tokens to color: the defined properties in draft-05 order, then the
// others sorted by name. Values longer than maxShown are shortened.
func (r *result) SettingsJSON() [][]token {
	s := r.Settings
	if s == nil {
		return nil
	}

	type member struct {
		name  string
		value []token
	}

	var members []member

	add := func(name string, value []token) {
		members = append(members, member{name, value})
	}

	add("providerId", str(s.ProviderID))
	add("providerName", str(s.ProviderName))

	if s.ProviderDisplayName != "" {
		add("providerDisplayName", str(s.ProviderDisplayName))
	}

	if s.URLSyncUX != "" {
		add("urlSyncUX", str(s.URLSyncUX))
	}

	add("urlAPI", str(s.URLAPI))

	if s.NameServers != nil {
		add("nameServers", list(s.NameServers))
	}

	if s.Crit != nil {
		add("crit", list(s.Crit))
	}

	names := make([]string, 0, len(s.Extensions))
	for name := range s.Extensions {
		names = append(names, name)
	}

	slices.Sort(names)

	for _, name := range names {
		add(name, raw(s.Extensions[name]))
	}

	lines := [][]token{{{Text: "{"}}}
	for i, m := range members {
		line := append([]token{{Text: "  "}, {Class: "k", Text: quote(m.name)}, {Text: ": "}}, m.value...)
		if i < len(members)-1 {
			line = append(line, token{Text: ","})
		}

		lines = append(lines, line)
	}

	return append(lines, []token{{Text: "}"}})
}

func str(v string) []token {
	return []token{{Class: "s", Text: quote(shorten(v))}}
}

func list(vs []string) []token {
	out := []token{{Text: "["}}
	for i, v := range vs {
		if i > 0 {
			out = append(out, token{Text: ", "})
		}

		out = append(out, str(v)...)
	}

	return append(out, token{Text: "]"})
}

// raw returns a value of a property draft-05 does not define, compact and
// without the escapes JSON allows but does not need, such as \/.
func raw(v json.RawMessage) []token {
	dec := json.NewDecoder(bytes.NewReader(v))
	dec.UseNumber()

	var value any
	if dec.Decode(&value) != nil {
		return []token{{Class: "n", Text: "…"}}
	}

	if str, ok := value.(string); ok {
		return []token{{Class: "s", Text: quote(shorten(str))}}
	}

	return []token{{Class: "n", Text: shorten(encode(value))}}
}

// quote quotes v as a JSON string.
func quote(v string) string {
	return encode(v)
}

// encode returns v as compact JSON, without escaping HTML characters: the
// page escapes them.
func encode(v any) string {
	var buf bytes.Buffer

	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)

	if enc.Encode(v) != nil {
		return "…"
	}

	return strings.TrimSuffix(buf.String(), "\n")
}
