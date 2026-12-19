package dnszone_test

import (
	"strings"
	"testing"

	"go.seamlessconnect.org/seamless/dc/dnszone"
)

func TestValidRecordName(t *testing.T) {
	t.Parallel()

	host := dnszone.NameOptions{Wildcard: true, TrailingDot: true}
	label63 := strings.Repeat("a", 63)

	tests := []struct {
		name string
		opts dnszone.NameOptions
		want bool
	}{
		{"www", dnszone.NameOptions{}, true},
		{"WWW.Example.com", dnszone.NameOptions{}, true},
		{"_sip._tcp", dnszone.NameOptions{}, true},
		{"dkim1_key", dnszone.NameOptions{}, true},
		{"bücher", dnszone.NameOptions{}, true},
		{"Bücher", dnszone.NameOptions{}, true}, // lowered first
		{"xn--bcher-kva", dnszone.NameOptions{}, true},
		{"192.0.2.1", dnszone.NameOptions{}, true}, // all-digit labels are allowed here
		{"*.example.com", host, true},
		{"*", host, true},
		{"www.example.com.", host, true},
		{label63, dnszone.NameOptions{}, true},
		{"", dnszone.NameOptions{}, false},
		{"*.example.com", dnszone.NameOptions{}, false},
		{"a.*", host, false},
		{"www.example.com.", dnszone.NameOptions{}, false},
		{"www..example", dnszone.NameOptions{}, false},
		{"-www", dnszone.NameOptions{}, false},
		{"_sip-", dnszone.NameOptions{}, false},
		{"ab--cd", dnszone.NameOptions{}, false}, // reserved, not an A-label
		{"xn--zz", dnszone.NameOptions{}, false}, // not a valid A-label
		{"x♥y", dnszone.NameOptions{}, false},
		{"a b", dnszone.NameOptions{}, false},
		{label63 + "a", dnszone.NameOptions{}, false},
		{strings.Repeat(label63+".", 4) + "a", dnszone.NameOptions{}, false}, // 257 octets
	}

	for _, tt := range tests {
		if got := dnszone.ValidRecordName(tt.name, tt.opts); got != tt.want {
			t.Errorf("ValidRecordName(%q, %+v) = %v, want %v", tt.name, tt.opts, got, tt.want)
		}
	}
}

func TestValidDomainName(t *testing.T) {
	t.Parallel()

	for name, want := range map[string]bool{
		"example.com":           true,
		"Example.COM":           true,
		"bücher.example":        true,
		"xn--bcher-kva.example": true,
		"example":               false, // one label
		"example.com.":          false, // trailing dot
		"example.123":           false, // all-digit last label
		"_dc.example.com":       false, // no underscore
		"Bücher.example":        false, // upper-case U-label: not lowered here
		"☃.example.com":         false, // IDNA2008 disallows symbols
		"":                      false,
	} {
		if got := dnszone.ValidDomainName(name); got != want {
			t.Errorf("ValidDomainName(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestValidUnderscoreLabel(t *testing.T) {
	t.Parallel()

	for label, want := range map[string]bool{
		"_dc": true, "_dck-1": true, "_" + strings.Repeat("a", 62): true,
		"_": false, "dc": false, "_dc_1": false, "_" + strings.Repeat("a", 63): false,
	} {
		if got := dnszone.ValidUnderscoreLabel(label); got != want {
			t.Errorf("ValidUnderscoreLabel(%q) = %v, want %v", label, got, want)
		}
	}
}

// TestIDNA2008Context checks the CONTEXTJ and CONTEXTO rules of RFC 5892
// Appendix A, with the results of Python's idna package.
func TestIDNA2008Context(t *testing.T) {
	t.Parallel()

	for label, want := range map[string]bool{
		"l\u00b7l":                 true,  // middle dot between "l"
		"a\u00b7b":                 false, // middle dot elsewhere
		"\u0375\u03b1":             true,  // keraia before Greek
		"a\u0375b":                 false,
		"\u05d0\u05f3":             true, // geresh after Hebrew
		"\u05f3\u05d0":             false,
		"\u30a2\u30fb\u30a2":       true, // katakana middle dot with katakana
		"a\u30fbb":                 false,
		"\u0915\u094d\u200d\u0937": true, // ZWJ after a virama
		"\u0646\u0627\u0645\u0647\u200c\u0627\u06cc": true, // ZWNJ between joining letters
		"a\u200db":           false,
		"\u0628\u0661\u0662": true,  // Arabic-Indic digits
		"\u0628\u06f1\u06f2": true,  // extended Arabic-Indic digits
		"\u0628\u0661\u06f2": false, // the two mixed
	} {
		if got := dnszone.ValidDomainName(label + ".example"); got != want {
			t.Errorf("ValidDomainName(%+q) = %v, want %v", label+".example", got, want)
		}
	}
}

// TestIDNA2008Exceptions checks code points whose IDNA2008 property is not
// what their general category suggests (RFC 5892 Section 2), with the
// results of the reference.
func TestIDNA2008Exceptions(t *testing.T) {
	t.Parallel()

	for label, want := range map[string]bool{
		"\u0628\u0640\u0628": false, // ARABIC TATWEEL: Lm, DISALLOWED by exception
		"x\u07fay":           false, // NKO LAJANYALAN: Lm, DISALLOWED by exception
		"\u3031x":            false, // VERTICAL KANA REPEAT MARK: Lm, DISALLOWED by exception
		"\u00aa":             false, // FEMININE ORDINAL INDICATOR: Lo, but unstable under NFKC
		"\u00b5x":            false, // MICRO SIGN: Ll, but unstable under NFKC
		"a\u2603b":           false, // SNOWMAN: So
		"stra\u00dfe":        true,  // SHARP S: PVALID by exception
		"\u3007x":            true,  // IDEOGRAPHIC NUMBER ZERO: Nl, PVALID by exception
		"\u0f0b":             true,  // TIBETAN MARK INTERSYLLABIC TSHEG: Po, PVALID by exception
		"\u3005x":            true,  // IDEOGRAPHIC ITERATION MARK: Lm
	} {
		if got := dnszone.ValidDomainName(label + ".example"); got != want {
			t.Errorf("ValidDomainName(%+q) = %v, want %v", label+".example", got, want)
		}
	}
}
