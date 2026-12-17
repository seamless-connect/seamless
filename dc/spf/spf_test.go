package spf_test

import (
	"errors"
	"testing"

	"go.seamlessconnect.org/seamless/dc/spf"
)

func TestParseTerm(t *testing.T) {
	t.Parallel()

	tests := []struct {
		term string
		want spf.Term
	}{
		{"all", spf.Term{Name: "all"}},
		{"-all", spf.Term{Qualifier: "-", Name: "all"}},
		{"+INCLUDE:_spf.example.net", spf.Term{Qualifier: "+", Name: "include", Sep: ":", Value: "_spf.example.net"}},
		{"a", spf.Term{Name: "a"}},
		{"a/24", spf.Term{Name: "a", Sep: "/", Value: "24"}},
		{"mx:mail.example.com/24//64", spf.Term{Name: "mx", Sep: ":", Value: "mail.example.com/24//64"}},
		{"ip4:192.0.2.0/24", spf.Term{Name: "ip4", Sep: ":", Value: "192.0.2.0/24"}},
		{"ptr", spf.Term{Name: "ptr"}},
		{"exists:%{i}.%{l1r+-}.example.com", spf.Term{Name: "exists", Sep: ":", Value: "%{i}.%{l1r+-}.example.com"}},
		{"exp=explain.%{d}.%{c}", spf.Term{Name: "exp", Sep: "=", Value: "explain.%{d}.%{c}"}},
		{"redirect=_spf.example.net", spf.Term{Name: "redirect", Sep: "=", Value: "_spf.example.net"}},
		{"custom=a%%b%_c%-d", spf.Term{Name: "custom", Sep: "=", Value: "a%%b%_c%-d"}},
		{"a:%{d}/24", spf.Term{Name: "a", Sep: ":", Value: "%{d}/24"}},
	}

	for _, tt := range tests {
		got, err := spf.ParseTerm(tt.term)
		if err != nil || got != tt.want {
			t.Errorf("ParseTerm(%q) = %+v, %v; want %+v", tt.term, got, err, tt.want)
		}
	}

	for _, bad := range []string{
		"", "1a", "foo", "all:x", "include", "include:", "ip4", "ip6:", "ptr/24", "a!b",
		"-exp=x", "v=spf1", "exists:%{z}", "exists:%{c}", "exists:%x", "exists:%{d", "include:é",
	} {
		if got, err := spf.ParseTerm(bad); !errors.Is(err, spf.ErrInvalidTerm) {
			t.Errorf("ParseTerm(%q) = %+v, %v; want ErrInvalidTerm", bad, got, err)
		}
	}
}

func TestParseRules(t *testing.T) {
	t.Parallel()

	terms, err := spf.ParseRules("  include:_spf.example.net\tip4:192.0.2.1\x1ca ")
	if err != nil || len(terms) != 3 || terms[1].Name != "ip4" || terms[2].Name != "a" {
		t.Errorf("ParseRules = %+v, %v", terms, err)
	}

	for _, bad := range []string{"", "   ", "include:a.example -all", "redirect=a.example", "v=spf1 a", "a foo"} {
		if got, err := spf.ParseRules(bad); !errors.Is(err, spf.ErrInvalidTerm) {
			t.Errorf("ParseRules(%q) = %+v, %v; want ErrInvalidTerm", bad, got, err)
		}
	}
}

func TestIsRecord(t *testing.T) {
	t.Parallel()

	for text, want := range map[string]bool{
		"v=spf1":         true,
		"v=spf1 -all":    true,
		"V=SPF1 a":       true,
		"v=spf10":        false,
		"v=spf1\t-all":   false,
		"spf1":           false,
		"":               false,
		"google-site=ab": false,
	} {
		if got := spf.IsRecord(text); got != want {
			t.Errorf("IsRecord(%q) = %v, want %v", text, got, want)
		}
	}
}
