package compliance

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strconv"

	"go.yaml.in/yaml/v3"
)

// NodeJSON converts a YAML node to JSON, keeping what the suite's types
// say: a YAML float stays a JSON number with a fraction (300.0 is not 300),
// and mapping keys keep their order. Implementations check the difference:
// a template ttl of 300.0 is invalid.
func NodeJSON(n *yaml.Node) ([]byte, error) {
	var b bytes.Buffer
	if err := writeJSON(&b, n, nil); err != nil {
		return nil, err
	}

	return b.Bytes(), nil
}

// writeJSON writes n. aliases holds the aliases being expanded, to refuse an
// alias inside the node it names, such as &a [*a].
func writeJSON(b *bytes.Buffer, n *yaml.Node, aliases []*yaml.Node) error {
	switch n.Kind {
	case yaml.DocumentNode:
		return writeJSON(b, n.Content[0], aliases)
	case yaml.AliasNode:
		if slices.Contains(aliases, n.Alias) {
			return fmt.Errorf("line %d: alias *%s refers to itself", n.Line, n.Value)
		}

		return writeJSON(b, n.Alias, append(aliases, n.Alias))
	case yaml.MappingNode:
		return writeMapping(b, n, aliases)
	case yaml.SequenceNode:
		b.WriteByte('[')
		for i, c := range n.Content {
			if i > 0 {
				b.WriteByte(',')
			}

			if err := writeJSON(b, c, aliases); err != nil {
				return err
			}
		}

		b.WriteByte(']')

		return nil
	case yaml.ScalarNode:
		return writeScalar(b, n)
	default:
		return fmt.Errorf("line %d: unexpected YAML node kind %v", n.Line, n.Kind)
	}
}

func writeMapping(b *bytes.Buffer, n *yaml.Node, aliases []*yaml.Node) error {
	b.WriteByte('{')
	for i := 0; i < len(n.Content); i += 2 {
		if i > 0 {
			b.WriteByte(',')
		}

		key, err := json.Marshal(n.Content[i].Value)
		if err != nil {
			return err
		}

		b.Write(key)
		b.WriteByte(':')

		if err := writeJSON(b, n.Content[i+1], aliases); err != nil {
			return err
		}
	}

	b.WriteByte('}')

	return nil
}

func writeScalar(b *bytes.Buffer, n *yaml.Node) error {
	switch n.ShortTag() {
	case "!!null":
		b.WriteString("null")
	case "!!bool", "!!int":
		var v any
		if err := n.Decode(&v); err != nil {
			return err
		}

		out, err := json.Marshal(v)
		if err != nil {
			return err
		}

		b.Write(out)
	case "!!float":
		var f float64
		if err := n.Decode(&f); err != nil {
			return err
		}

		if math.IsNaN(f) || math.IsInf(f, 0) {
			return fmt.Errorf("line %d: %s has no JSON form", n.Line, n.Value)
		}

		s := strconv.FormatFloat(f, 'g', -1, 64)
		if f == math.Trunc(f) && math.Abs(f) < 1e21 {
			s = strconv.FormatFloat(f, 'f', 1, 64)
		}

		b.WriteString(s)
	default:
		out, err := json.Marshal(n.Value)
		if err != nil {
			return err
		}

		b.Write(out)
	}

	return nil
}
