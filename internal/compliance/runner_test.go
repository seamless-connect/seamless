package compliance

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"go.seamlessconnect.org/seamless/dc/dnszone"
)

var errRejected = errors.New("rejected")

// oracleZone returns a zone that meets exp: its zone, else its contains
// records plus an SPF record for each spf_terms name that has none.
func oracleZone(exp *Expect) []dnszone.Record {
	if exp == nil {
		return nil
	}

	if exp.Zone != nil {
		return DNSRecords(*exp.Zone)
	}

	var zone []dnszone.Record
	if exp.Contains != nil {
		zone = DNSRecords(*exp.Contains)
	}

	for name, terms := range exp.SPFTerms {
		if _, found, _ := SPFTerms(zone, name); found || terms == nil {
			continue
		}

		text := strings.Join(append([]string{"v=spf1"}, *terms...), " ")
		zone = append(zone, dnszone.Record{Name: name, Type: dnszone.TypeTXT, TTL: 300, Data: dnszone.FormatTXT(text)})
	}

	return zone
}

// oracleApply gives the result each expectation in exps asks for, one per
// call, and records the zone each call started from.
type oracleApply struct {
	exps   []*Expect
	inputs [][]dnszone.Record
}

func (o *oracleApply) apply(_ context.Context, in ApplyInput) ([]dnszone.Record, error) {
	exp := o.exps[len(o.inputs)]
	o.inputs = append(o.inputs, in.Zone)

	if exp != nil && exp.Outcome == "error" {
		return nil, errRejected
	}

	return oracleZone(exp), nil
}

func rejectAll(context.Context, ApplyInput) ([]dnszone.Record, error) { return nil, errRejected }

func keepZone(_ context.Context, in ApplyInput) ([]dnszone.Record, error) { return in.Zone, nil }

func expectsSuccess(exp *Expect) bool { return exp == nil || exp.Outcome == "success" }

// TestRunApplyCaseOracle runs every apply case with an implementation that
// returns what the case expects, which must pass, and with ones that reject
// every apply or change nothing, which must fail where the case says so.
func TestRunApplyCaseOracle(t *testing.T) {
	t.Parallel()

	ran, unchangedFailed := 0, 0
	for _, c := range Cases[ApplyCase](t, Apply) {
		if _, ok := suiteIssues[c.ID]; ok {
			continue
		}

		oracle := &oracleApply{exps: []*Expect{c.Expect}}
		r := runApplyCase(t.Context(), c, oracle.apply)
		if r.skip != "" {
			continue
		}

		ran++
		if !r.OK() {
			t.Errorf("%s: the expected result fails its own case: %q", c.ID, r.Problems)
		}

		if len(r.Warnings) > 0 {
			t.Errorf("%s: the expected result gives warnings: %q", c.ID, r.Warnings)
		}

		if !slices.Equal(oracle.inputs[0], DNSRecords(c.Input.Zone)) {
			t.Errorf("%s: the apply did not start from the case's zone", c.ID)
		}

		if r := runApplyCase(t.Context(), c, rejectAll); r.OK() == expectsSuccess(c.Expect) {
			t.Errorf("%s: rejecting gave problems %q", c.ID, r.Problems)
		}

		if c.Expect != nil && c.Expect.Zone != nil && !CompareZone(DNSRecords(c.Input.Zone), *c.Expect.Zone).OK() {
			unchangedFailed++
			if runApplyCase(t.Context(), c, keepZone).OK() {
				t.Errorf("%s: leaving the zone unchanged passed", c.ID)
			}
		}
	}

	if ran == 0 || unchangedFailed == 0 {
		t.Errorf("ran %d cases, %d expecting a change; want some of each", ran, unchangedFailed)
	}
}

// TestRunSequenceCaseOracle runs every sequence case with an implementation
// that returns what each step expects. It must pass, and each step must
// start from the zone of the last step that succeeded.
func TestRunSequenceCaseOracle(t *testing.T) {
	t.Parallel()

	for _, c := range Cases[ApplySequenceCase](t, ApplySequence) {
		exps := make([]*Expect, len(c.Input.Steps))
		for i, step := range c.Input.Steps {
			exps[i] = step.Expect
		}

		oracle := &oracleApply{exps: exps}
		r := runSequenceCase(t.Context(), c, oracle.apply)
		if r.skip != "" {
			t.Errorf("%s: skipped: %s", c.ID, r.skip)
			continue
		}

		if !r.OK() || len(r.Warnings) > 0 {
			t.Errorf("%s: the expected results fail: %q %q", c.ID, r.Problems, r.Warnings)
		}

		if len(oracle.inputs) != len(exps) {
			t.Fatalf("%s: %d applies for %d steps", c.ID, len(oracle.inputs), len(exps))
		}

		want := DNSRecords(c.Input.Zone)
		for i, exp := range exps {
			if !slices.Equal(oracle.inputs[i], want) {
				t.Errorf("%s step %d: started from the wrong zone", c.ID, i+1)
			}

			if expectsSuccess(exp) {
				want = oracleZone(exp)
			}
		}

		anySuccess := slices.ContainsFunc(exps, expectsSuccess)
		if r := runSequenceCase(t.Context(), c, rejectAll); r.OK() == anySuccess {
			t.Errorf("%s: rejecting every step gave problems %q", c.ID, r.Problems)
		}
	}
}

// TestRunSequenceCaseAfterFailure checks that the step after a failed step
// starts from the zone before it. The suite has no such sequence: its only
// failing step is the last.
func TestRunSequenceCaseAfterFailure(t *testing.T) {
	t.Parallel()

	var c ApplySequenceCase
	err := yaml.Unmarshal([]byte(`
id: after_failure
kind: both
input:
  domain: example.com
  zone: [{name: example.com., type: A, ttl: 300, rdata: 192.0.2.1}]
  templates: [{providerId: provider.example, serviceId: test, records: []}]
  steps:
    - template_ref: {providerId: provider.example, serviceId: test}
      expect: {outcome: success, zone: [{name: example.com., type: A, ttl: 300, rdata: 192.0.2.2}]}
    - template_ref: {providerId: provider.example, serviceId: test}
      expect: {outcome: error}
    - template_ref: {providerId: provider.example, serviceId: test}
`), &c)
	if err != nil {
		t.Fatal(err)
	}

	oracle := &oracleApply{exps: []*Expect{c.Input.Steps[0].Expect, c.Input.Steps[1].Expect, nil}}
	if r := runSequenceCase(t.Context(), c, oracle.apply); !r.OK() || r.skip != "" {
		t.Fatalf("problems %q, skip %q", r.Problems, r.skip)
	}

	want := []dnszone.Record{{Name: "example.com.", Type: dnszone.TypeA, TTL: 300, Data: "192.0.2.2"}}
	if got := oracle.inputs[2]; !slices.Equal(got, want) {
		t.Errorf("step 3 started from %v, want the zone after step 1, %v", got, want)
	}
}

func TestUnselected(t *testing.T) {
	t.Parallel()

	tests := []struct {
		meta Meta
		opts Options
		skip bool
	}{
		{Meta{Kind: KindBoth}, Options{}, false},
		{Meta{Kind: KindBoth}, Options{Tracking: true}, false},
		{Meta{Kind: KindNonTracking}, Options{}, false},
		{Meta{Kind: KindNonTracking}, Options{Tracking: true}, true},
		{Meta{Kind: KindTracking}, Options{}, true},
		{Meta{Kind: KindTracking}, Options{Tracking: true}, false},
		{Meta{Kind: KindBoth, Tags: []string{"spfm"}}, Options{SkipTags: []string{"spfm"}}, true},
		{Meta{Kind: KindBoth, Tags: []string{"spfm"}}, Options{SkipTags: []string{"redirect"}}, false},
		{Meta{ID: "d05_srv_port_leading_zero", Kind: KindBoth}, Options{}, true},
		{Meta{ID: "x", Kind: KindBoth}, Options{Skip: map[string]string{"x": "reason"}}, true},
		{Meta{ID: "y", Kind: KindBoth}, Options{Skip: map[string]string{"x": "reason"}}, false},
	}

	for _, tt := range tests {
		if got := unselected(tt.opts, tt.meta) != ""; got != tt.skip {
			t.Errorf("unselected(%+v, %+v) skips = %v, want %v", tt.opts, tt.meta, got, tt.skip)
		}
	}
}

// TestRejectedApplyLeavesZone checks the zone an implementation returns with
// an error: nil or the zone unchanged passes, anything else fails.
func TestRejectedApplyLeavesZone(t *testing.T) {
	t.Parallel()

	var c ApplyCase
	err := yaml.Unmarshal([]byte(`
id: rejected
kind: both
input:
  domain: example.com
  template: {providerId: provider.example, serviceId: test, records: []}
  zone: [{name: example.com., type: A, ttl: 300, rdata: 192.0.2.1}]
expect: {outcome: error}
`), &c)
	if err != nil {
		t.Fatal(err)
	}

	changed := func(_ context.Context, in ApplyInput) ([]dnszone.Record, error) {
		in.Zone[0].Data = "192.0.2.2"
		return in.Zone, errRejected
	}

	newTTL := func(_ context.Context, in ApplyInput) ([]dnszone.Record, error) {
		in.Zone[0].TTL = 600
		return in.Zone, errRejected
	}

	unchanged := func(_ context.Context, in ApplyInput) ([]dnszone.Record, error) { return in.Zone, errRejected }

	for name, tt := range map[string]struct {
		apply ApplyFunc
		ok    bool
	}{
		"nil":       {rejectAll, true},
		"unchanged": {unchanged, true},
		"changed":   {changed, false},
		"new TTL":   {newTTL, false},
	} {
		if r := runApplyCase(t.Context(), c, tt.apply); r.OK() != tt.ok {
			t.Errorf("%s: problems %q, want OK %v", name, r.Problems, tt.ok)
		}
	}
}
