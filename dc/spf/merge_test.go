package spf

import (
	"errors"
	"slices"
	"testing"
)

// TestMerge checks Merge against the results of merge_spf_terms in the
// Python reference for the same inputs.
func TestMerge(t *testing.T) {
	tests := []struct {
		existing, rules, want []string
		err                   bool
	}{
		{existing: nil, rules: []string{"include:a.example"}, want: []string{"include:a.example"}},
		{existing: []string{"include:a.example", "~all"}, rules: []string{"include:A.Example"}, want: []string{"include:a.example", "~all"}},
		{existing: []string{"include:a.example", "~all"}, rules: []string{"+include:a.example"}, want: []string{"include:a.example", "~all"}},
		{existing: []string{"-include:a.example", "~all"}, rules: []string{"include:a.example"}, want: []string{"include:a.example", "~all"}},
		{existing: []string{"include:a.example", "~all"}, rules: []string{"-include:a.example"}, want: []string{"include:a.example", "~all"}},
		{existing: []string{"?a", "~mx"}, rules: []string{"-a", "mx", "a"}, want: []string{"a", "mx"}},
		{existing: []string{"ip4:192.0.2.0/24", "-all"}, rules: []string{"ip4:192.0.2.0/24", "ip4:198.51.100.1"}, want: []string{"ip4:198.51.100.1", "ip4:192.0.2.0/24", "-all"}},
		{existing: []string{"exists:%{i}.Example.net", "~all"}, rules: []string{"exists:%{i}.example.net"}, want: []string{"exists:%{i}.Example.net", "~all"}},
		{existing: []string{"exists:%{I}.example.net", "~all"}, rules: []string{"exists:%{i}.example.net"}, want: []string{"exists:%{i}.example.net", "exists:%{I}.example.net", "~all"}},
		{existing: []string{"exp=Explain.%{d}", "~all"}, rules: []string{"exp=explain.%{d}"}, want: []string{"exp=Explain.%{d}", "~all"}},
		{existing: []string{"exp=a.example", "~all"}, rules: []string{"exp=b.example"}, err: true},
		{existing: []string{"redirect=_spf.example.net"}, rules: []string{"include:a.example"}, err: true},
		{existing: []string{"exp=a.example", "exp=b.example"}, rules: []string{"a"}, err: true},
		{existing: []string{"foo=Bar", "~all"}, rules: []string{"foo=bar"}, want: []string{"foo=bar", "foo=Bar", "~all"}},
		{existing: []string{"~all"}, rules: []string{"-all"}, want: []string{"-all", "~all"}},
		{existing: []string{"include:a.example", "include:a.example", "~all"}, rules: []string{"+include:a.example"}, want: []string{"include:a.example", "include:a.example", "~all"}},
		{existing: nil, rules: []string{"?mx", "-mx", "mx"}, want: []string{"mx"}},
		{existing: []string{"mx", "~all"}, rules: []string{"mx:mail.example.net", "mx/24"}, want: []string{"mx:mail.example.net", "mx/24", "mx", "~all"}},
		{existing: []string{"a:%{d}.EXAMPLE.net/24", "~all"}, rules: []string{"a:%{d}.example.NET/24"}, want: []string{"a:%{d}.EXAMPLE.net/24", "~all"}},
		{existing: []string{"bad%term"}, rules: []string{"a"}, err: true},
		{existing: []string{"a"}, rules: []string{"include"}, err: true},
	}

	for _, tt := range tests {
		existing := slices.Clone(tt.existing)

		got, err := Merge(existing, tt.rules)
		if tt.err {
			if err == nil {
				t.Errorf("Merge(%q, %q) = %q, want an error", tt.existing, tt.rules, got)
			}

			continue
		}

		if err != nil || !slices.Equal(got, tt.want) {
			t.Errorf("Merge(%q, %q) = %q, %v; want %q", tt.existing, tt.rules, got, err, tt.want)
		}

		if !slices.Equal(existing, tt.existing) {
			t.Errorf("Merge(%q, %q) changed its input to %q", tt.existing, tt.rules, existing)
		}
	}
}

func TestMergeUnmergeable(t *testing.T) {
	for _, existing := range [][]string{
		{"redirect=_spf.example.net"},
		{"exp=a.example", "exp=b.example"},
	} {
		if _, err := Merge(existing, []string{"a"}); !errors.Is(err, ErrUnmergeable) {
			t.Errorf("Merge(%q): err = %v, want %v", existing, err, ErrUnmergeable)
		}
	}

	if _, err := Merge([]string{"exp=a.example"}, []string{"exp=b.example"}); !errors.Is(err, ErrUnmergeable) {
		t.Errorf("two exp=: err = %v, want %v", err, ErrUnmergeable)
	}
}

func TestParseRecord(t *testing.T) {
	got, err := ParseRecord("V=SPF1  include:_spf.example.net\t-all")
	if want := []string{"include:_spf.example.net", "-all"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("ParseRecord = %q, %v; want %q", got, err, want)
	}

	for _, text := range []string{"v=spf10 a", "spf1 a", "v=spf1 bad%term"} {
		if _, err := ParseRecord(text); !errors.Is(err, ErrInvalidTerm) {
			t.Errorf("ParseRecord(%q): err = %v, want %v", text, err, ErrInvalidTerm)
		}
	}

	if got := Record([]string{"a", "~all"}); got != "v=spf1 a ~all" {
		t.Errorf("Record = %q", got)
	}
}
