package dnszone

import (
	"fmt"
	"strings"

	"golang.org/x/net/idna"
)

// CanonicalName returns name in the form used to compare names: every label
// in lower case and in IDNA A-label form, with a trailing dot. "Bücher.Example.COM"
// gives "xn--bcher-kva.example.com.". The root is ".".
//
// ASCII labels are only lowered, so underscore labels such as "_sip" and
// labels that are not host names pass unchanged. A label that is not ASCII
// is converted with the UTS #46 lookup mapping of IDNA2008, and the full
// stops UTS #46 treats as label separators ("。", "．", "｡") separate labels
// like ".". CanonicalName
// checks no other syntax; it is meant for comparing names, not validating
// them.
func CanonicalName(name string) (string, error) {
	name = labelDots.Replace(name)
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return ".", nil
	}

	labels := strings.Split(name, ".")
	for i, label := range labels {
		if isASCII(label) {
			labels[i] = strings.ToLower(label)
			continue
		}

		a, err := idna.Lookup.ToASCII(label)
		if err != nil {
			return "", fmt.Errorf("%w %q: label %q: %w", ErrInvalidName, name, label, err)
		}

		labels[i] = a
	}

	return strings.Join(labels, ".") + ".", nil
}

// labelDots maps the full stops that UTS #46 maps to "." (U+3002, U+FF0E and
// U+FF61) to ".".
var labelDots = strings.NewReplacer("\u3002", ".", "\uff0e", ".", "\uff61", ".")

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}

	return true
}
