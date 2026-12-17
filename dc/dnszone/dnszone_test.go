package dnszone_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"go.seamlessconnect.org/seamless/dc/dnszone"
)

func TestRecordString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		rec  dnszone.Record
		want string
	}{
		{dnszone.Record{Name: "www.example.com.", Type: dnszone.TypeA, TTL: 300, Data: "192.0.2.1"}, "www.example.com. 300 A 192.0.2.1"},
		{dnszone.Record{Name: "example.com.", Type: dnszone.TypeTXT, TTL: 0, Data: `"a b"`}, `example.com. 0 TXT "a b"`},
		{dnszone.Record{Name: "example.com.", Type: dnszone.TypeREDIR301, Data: "https://example.net/"}, "example.com. REDIR301 https://example.net/"},
	}

	for _, tt := range tests {
		if got := tt.rec.String(); got != tt.want {
			t.Errorf("String() = %q, want %q", got, tt.want)
		}
	}
}

func TestTypePseudo(t *testing.T) {
	t.Parallel()

	for typ, want := range map[dnszone.Type][2]bool{
		dnszone.TypeA:         {false, false},
		dnszone.TypeTXT:       {false, false},
		dnszone.TypeAPEXCNAME: {true, false},
		dnszone.TypeREDIR301:  {true, true},
		dnszone.TypeREDIR302:  {true, true},
	} {
		if got := [2]bool{typ.Pseudo(), typ.Redirect()}; got != want {
			t.Errorf("%s: Pseudo, Redirect = %v, want %v", typ, got, want)
		}
	}
}

func TestParseTXT(t *testing.T) {
	t.Parallel()

	tests := []struct {
		data string
		want []string
	}{
		{`"v=spf1 ~all"`, []string{"v=spf1 ~all"}},
		{`"a" "b"`, []string{"a", "b"}},
		{"  \"a\"\t\"b\"  ", []string{"a", "b"}},
		{`abc def`, []string{"abc", "def"}},
		{`""`, []string{""}},
		{``, nil},
		{`"say \"hi\""`, []string{`say "hi"`}},
		{`"back\\slash"`, []string{`back\slash`}},
		{`"\065\066"`, []string{"AB"}},
		{`"\255"`, []string{"\xff"}},
		{`a\ b`, []string{"a b"}},
		{`"bücher"`, []string{"bücher"}},
	}

	for _, tt := range tests {
		got, err := dnszone.ParseTXT(tt.data)
		if err != nil || !slices.Equal(got, tt.want) {
			t.Errorf("ParseTXT(%q) = %q, %v; want %q", tt.data, got, err, tt.want)
		}
	}

	long := strings.Repeat("a", dnszone.MaxStringLen)
	if _, err := dnszone.ParseTXT(`"` + long + `"`); err != nil {
		t.Errorf("ParseTXT of a %d-octet string: %v", len(long), err)
	}

	for _, bad := range []string{`"open`, `"a\`, `"\12"`, `"\256"`, `a\`, `"` + long + `a"`, long + `\255`} {
		if got, err := dnszone.ParseTXT(bad); !errors.Is(err, dnszone.ErrMalformedTXT) {
			t.Errorf("ParseTXT(%q) = %q, %v; want ErrMalformedTXT", bad, got, err)
		}
	}
}

func TestFormatTXT(t *testing.T) {
	t.Parallel()

	tests := []struct {
		text string
		want string
	}{
		{"", `""`},
		{"v=spf1 ~all", `"v=spf1 ~all"`},
		{`say "hi" \o/`, `"say \"hi\" \\o/"`},
		{"tab\there", `"tab\009here"`},
		{strings.Repeat("a", 256), `"` + strings.Repeat("a", 255) + `" "a"`},
	}

	for _, tt := range tests {
		if got := dnszone.FormatTXT(tt.text); got != tt.want {
			t.Errorf("FormatTXT(%q) = %q, want %q", tt.text, got, tt.want)
		}
	}
}

func TestFormatTXTRoundTrip(t *testing.T) {
	t.Parallel()

	for _, text := range []string{
		"",
		"plain",
		`quotes " and \ backslashes`,
		"\x00\x01\n\x7f",
		strings.Repeat("ü", 300), // 600 octets: splits must not cut a rune
		strings.Repeat("x", 254) + "ü" + strings.Repeat("y", 10),
		"\xff\xfe not UTF-8 " + strings.Repeat("\xff", 300),
	} {
		data := dnszone.FormatTXT(text)

		strs, err := dnszone.ParseTXT(data)
		if err != nil {
			t.Fatalf("ParseTXT(FormatTXT(%q)): %v", text, err)
		}

		if got := strings.Join(strs, ""); got != text {
			t.Errorf("round trip of %q gave %q", text, got)
		}

		for _, s := range strs {
			if len(s) > dnszone.MaxStringLen {
				t.Errorf("FormatTXT(%q): string of %d octets", text, len(s))
			}
		}
	}
}

func TestFormatTXTKeepsRunesWhole(t *testing.T) {
	t.Parallel()

	text := strings.Repeat("x", 254) + "ü" // ü is 2 octets and would straddle 255
	strs, err := dnszone.ParseTXT(dnszone.FormatTXT(text))
	if err != nil {
		t.Fatal(err)
	}

	if len(strs) != 2 || strs[1] != "ü" {
		t.Errorf("strings = %q, want the ü whole in the second", strs)
	}
}

func TestTXTText(t *testing.T) {
	t.Parallel()

	got, err := dnszone.TXTText(`"v=spf1 " "~all"`)
	if err != nil || got != "v=spf1 ~all" {
		t.Errorf("TXTText = %q, %v", got, err)
	}

	if _, err := dnszone.TXTText(`"open`); err == nil {
		t.Error("TXTText of a malformed value: no error")
	}
}

func TestCanonicalName(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		want string
	}{
		{"www.example.com.", "www.example.com."},
		{"WWW.Example.COM", "www.example.com."},
		{"bücher.example.com.", "xn--bcher-kva.example.com."},
		{"Bücher.example.com", "xn--bcher-kva.example.com."},
		{"xn--bcher-kva.example.com.", "xn--bcher-kva.example.com."},
		{"_sip._tcp.example.com.", "_sip._tcp.example.com."},
		{"www.example\u3002com\u3002", "www.example.com."},
		{"bücher\uff0eexample\uff61com", "xn--bcher-kva.example.com."},
		{".", "."},
		{"", "."},
	}

	for _, tt := range tests {
		got, err := dnszone.CanonicalName(tt.name)
		if err != nil || got != tt.want {
			t.Errorf("CanonicalName(%q) = %q, %v; want %q", tt.name, got, err, tt.want)
		}
	}

	if got, err := dnszone.CanonicalName("a\u200d.example.com"); !errors.Is(err, dnszone.ErrInvalidName) {
		t.Errorf("CanonicalName of a label with a lone joiner = %q, %v; want ErrInvalidName", got, err)
	}
}
