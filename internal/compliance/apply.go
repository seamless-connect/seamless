package compliance

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"go.seamlessconnect.org/seamless/dc/dnszone"
)

// Kinds of apply and apply_sequence cases (suite README, "Kinds").
const (
	KindTracking    = "tracking"
	KindNonTracking = "non-tracking"
	KindBoth        = "both"
)

// TemplateRef names a template by its ids.
type TemplateRef struct {
	ProviderID string `yaml:"providerId"`
	ServiceID  string `yaml:"serviceId"`
}

// ApplyParams are the inputs of one apply, shared by apply cases and the
// steps of apply_sequence cases.
type ApplyParams struct {
	Host        string         `yaml:"host"`
	Params      map[string]any `yaml:"params"`
	GroupIDs    []string       `yaml:"group_ids"`
	Mode        string         `yaml:"mode"`
	QueryString string         `yaml:"query_string"`
	DNS         DNS            `yaml:"dns"`
}

// Expect is the expected result of one apply (suite README, "Expectations of
// apply and apply_sequence"). A nil Zone or Contains is not checked; an empty
// one is.
type Expect struct {
	Outcome  string               `yaml:"outcome"`
	Zone     *[]Record            `yaml:"zone"`
	Contains *[]Record            `yaml:"contains"`
	SPFTerms map[string]*[]string `yaml:"spf_terms"`
}

// ApplyCase is an apply case: one template apply on a zone.
type ApplyCase struct {
	Meta  `yaml:",inline"`
	Input struct {
		ApplyParams `yaml:",inline"`
		Domain      string       `yaml:"domain"`
		Template    yaml.Node    `yaml:"template"`
		TemplateRef *TemplateRef `yaml:"template_ref"`
		Zone        []Record     `yaml:"zone"`
	} `yaml:"input"`
	Expect *Expect `yaml:"expect"`
}

// ApplySequenceCase is an apply_sequence case: several applies in a row on
// one zone.
type ApplySequenceCase struct {
	Meta  `yaml:",inline"`
	Input struct {
		Domain    string      `yaml:"domain"`
		Zone      []Record    `yaml:"zone"`
		Templates []yaml.Node `yaml:"templates"`
		Steps     []Step      `yaml:"steps"`
	} `yaml:"input"`
}

// Step is one apply of an apply_sequence case.
type Step struct {
	ApplyParams `yaml:",inline"`
	TemplateRef TemplateRef `yaml:"template_ref"`
	Expect      *Expect     `yaml:"expect"`
}

// ApplyInput is what an implementation gets for one apply.
type ApplyInput struct {
	// Template is the template as JSON.
	Template []byte
	// Zone is the zone before the apply.
	Zone []dnszone.Record

	Domain      string
	Host        string // "" for the apex
	Params      map[string]string
	GroupIDs    []string
	Mode        string // "sync" or "async"
	QueryString string // as received, with sig and key
	DNS         DNS    // answers the public key lookup
}

// ApplyFunc applies a template and returns the zone after it, or an error
// when the apply is rejected. A rejected apply leaves the zone as it was
// (suite README, "Expectations"): with an error, an ApplyFunc returns nil or
// the zone unchanged, and the runners fail a case where it returns another.
type ApplyFunc func(ctx context.Context, in ApplyInput) ([]dnszone.Record, error)

// suiteIssues lists cases that cannot be run as the suite writes them, with
// the reason. Each one is reported upstream; remove it once the fix is
// synced.
var suiteIssues = map[string]string{
	// The unquoted 00080 is the string "00080" in YAML 1.1 (PyYAML) but the
	// number 80 in YAML 1.2 (go.yaml.in/yaml/v3), so the leading zero the
	// case tests is lost. Fixed upstream by quoting the value.
	"d05_srv_port_leading_zero":          "unquoted 00080 reads as the number 80 in YAML 1.2",
	"d05_srv_port_variable_leading_zero": "unquoted 00080 reads as the number 80 in YAML 1.2",
}

// Options select the cases an implementation runs.
type Options struct {
	// Tracking is set for an implementation that records which template
	// instance wrote which record. It runs the tracking cases; otherwise the
	// non-tracking cases run. Cases of kind both always run.
	Tracking bool
	// SkipTags skips the cases with any of these tags, for features the
	// implementation does not support.
	SkipTags []string
	// Skip skips cases by id, for a deliberate difference from the suite.
	// The value is the reason, reported with the skip.
	Skip map[string]string
}

// RunApply runs every apply case selected by opts as a subtest. Problems
// fail the subtest; warnings are logged. newApply is called once per case,
// so no state, such as record ownership, is shared between the cases, which
// run in parallel.
func RunApply(t *testing.T, opts Options, newApply func() ApplyFunc) {
	t.Helper()

	for _, c := range Cases[ApplyCase](t, Apply) {
		t.Run(c.ID, func(t *testing.T) {
			t.Parallel()
			report(t, opts, c.Meta, func() caseResult { return runApplyCase(t.Context(), c, newApply()) })
		})
	}
}

// RunApplySequence runs every apply_sequence case selected by opts as a
// subtest. newApply is called once per case, so an implementation can keep
// state, such as record ownership, across the steps of one case.
func RunApplySequence(t *testing.T, opts Options, newApply func() ApplyFunc) {
	t.Helper()

	for _, c := range Cases[ApplySequenceCase](t, ApplySequence) {
		t.Run(c.ID, func(t *testing.T) {
			t.Parallel()
			report(t, opts, c.Meta, func() caseResult { return runSequenceCase(t.Context(), c, newApply()) })
		})
	}
}

// Result is the outcome of checking one apply.
type Result struct {
	// Problems fail the case.
	Problems []string
	// Warnings are reported without failing it: TTL mismatches.
	Warnings []string
}

// OK reports whether there are no problems.
func (r Result) OK() bool { return len(r.Problems) == 0 }

// caseResult is the outcome of running one case. skip is set when the case
// cannot be run, with the reason.
type caseResult struct {
	Result
	skip string
}

// report skips m when opts does not select it, and otherwise runs it and
// reports the result on t.
func report(t *testing.T, opts Options, m Meta, run func() caseResult) {
	t.Helper()

	if reason := unselected(opts, m); reason != "" {
		t.Skip(reason)
	}

	r := run()
	if r.skip != "" {
		t.Skip(r.skip)
	}

	for _, w := range r.Warnings {
		t.Log("warning: " + w)
	}

	for _, p := range r.Problems {
		t.Error(p)
	}
}

// runApplyCase applies the case once and checks the result.
func runApplyCase(ctx context.Context, c ApplyCase, apply ApplyFunc) caseResult {
	tmpl, err := caseTemplate(c.Input.Template, c.Input.TemplateRef, nil)
	if err != nil {
		return caseResult{Result: Result{Problems: []string{err.Error()}}}
	}

	in, err := applyInput(tmpl, c.Input.Domain, c.Input.ApplyParams, DNSRecords(c.Input.Zone))
	if err != nil {
		return caseResult{skip: err.Error()}
	}

	before := slices.Clone(in.Zone)
	got, err := apply(ctx, in)

	r := CheckApply(c.Expect, got, err)
	if p := checkRejected(before, got, err); p != "" {
		r.Problems = append(r.Problems, p)
	}

	return caseResult{Result: r}
}

// runSequenceCase applies the steps of the case in order and checks each.
// A step starts from the zone after the last step that succeeded.
func runSequenceCase(ctx context.Context, c ApplySequenceCase, apply ApplyFunc) caseResult {
	var res caseResult

	zone := DNSRecords(c.Input.Zone)
	for i, step := range c.Input.Steps {
		prefix := fmt.Sprintf("step %d: ", i+1)

		tmpl, err := caseTemplate(yaml.Node{}, &step.TemplateRef, c.Input.Templates)
		if err != nil {
			res.Problems = append(res.Problems, prefix+err.Error())
			return res
		}

		in, err := applyInput(tmpl, c.Input.Domain, step.ApplyParams, zone)
		if err != nil {
			return caseResult{skip: prefix + err.Error()}
		}

		got, err := apply(ctx, in)

		r := CheckApply(step.Expect, got, err)
		if p := checkRejected(zone, got, err); p != "" {
			r.Problems = append(r.Problems, p)
		}

		for _, p := range r.Problems {
			res.Problems = append(res.Problems, prefix+p)
		}

		for _, w := range r.Warnings {
			res.Warnings = append(res.Warnings, prefix+w)
		}

		if err == nil {
			zone = got
		}
	}

	return res
}

// CheckApply checks the result of one apply against exp. A nil exp means
// the apply must succeed and nothing else is checked.
func CheckApply(exp *Expect, got []dnszone.Record, err error) Result {
	if exp == nil {
		exp = &Expect{Outcome: "success"}
	}

	switch exp.Outcome {
	case "error":
		if err == nil {
			return Result{Problems: []string{"apply succeeded, want error"}}
		}

		return Result{}
	case "success":
		if err != nil {
			return Result{Problems: []string{fmt.Sprintf("apply failed: %v", err)}}
		}
	default:
		return Result{Problems: []string{fmt.Sprintf("unknown outcome %q", exp.Outcome)}}
	}

	var r Result
	if exp.Zone != nil {
		r.add("zone differs", CompareZone(got, *exp.Zone))
	}

	if exp.Contains != nil {
		r.add("zone lacks records", CompareContains(got, *exp.Contains))
	}

	names := make([]string, 0, len(exp.SPFTerms))
	for name := range exp.SPFTerms {
		names = append(names, name)
	}

	slices.Sort(names)

	for _, name := range names {
		if p := checkSPF(got, name, exp.SPFTerms[name]); p != "" {
			r.Problems = append(r.Problems, p)
		}
	}

	return r
}

// checkRejected checks the zone returned with an error: nil, or the zone
// before the apply with every record and TTL as it was. It returns "" when
// there is no error.
func checkRejected(before, got []dnszone.Record, err error) string {
	if err == nil || got == nil {
		return ""
	}

	want := make([]Record, len(before))
	for i, r := range before {
		want[i] = Record{Name: r.Name, Type: r.Type, TTL: &r.TTL, RData: r.Data}
	}

	if d := CompareZone(got, want); !d.OK() || len(d.TTL) > 0 {
		return "the zone returned with the error is not the zone before the apply:\n" + d.String()
	}

	return ""
}

// add records the differences of d as one problem and its TTL mismatches as
// warnings.
func (r *Result) add(problem string, d ZoneDiff) {
	if !d.OK() {
		mismatch := ZoneDiff{Missing: d.Missing, Unexpected: d.Unexpected}
		r.Problems = append(r.Problems, problem+":\n"+mismatch.String())
	}

	r.Warnings = append(r.Warnings, d.Warnings()...)
}

func checkSPF(got []dnszone.Record, name string, want *[]string) string {
	terms, found, err := SPFTerms(got, name)
	switch {
	case err != nil:
		return err.Error()
	case want == nil && found:
		return fmt.Sprintf("SPF record at %s, want none: terms %q", name, terms)
	case want == nil:
		return ""
	case !found:
		return fmt.Sprintf("no SPF record at %s, want terms %q", name, *want)
	}

	if w := termSet(*want); !slices.Equal(terms, w) {
		return fmt.Sprintf("SPF terms at %s = %q, want %q", name, terms, w)
	}

	return ""
}

// unselected returns why opts does not select the case m, or "" when it
// does.
func unselected(opts Options, m Meta) string {
	if reason, ok := suiteIssues[m.ID]; ok {
		return "suite issue: " + reason
	}

	if reason, ok := opts.Skip[m.ID]; ok {
		return reason
	}

	want := KindNonTracking
	if opts.Tracking {
		want = KindTracking
	}

	if m.Kind != KindBoth && m.Kind != want {
		return "kind " + m.Kind
	}

	for _, tag := range m.Tags {
		if slices.Contains(opts.SkipTags, tag) {
			return "tag " + tag
		}
	}

	return ""
}

// caseTemplate returns the template of a case as JSON: the inline template,
// else the template of inline with the ids of ref, else the suite file ref
// names.
func caseTemplate(tmpl yaml.Node, ref *TemplateRef, inline []yaml.Node) ([]byte, error) {
	if !tmpl.IsZero() {
		return NodeJSON(&tmpl)
	}

	if ref == nil {
		return nil, errors.New("case has neither template nor template_ref")
	}

	for i := range inline {
		var ids TemplateRef
		if err := inline[i].Decode(&ids); err != nil {
			return nil, err
		}

		if strings.EqualFold(ids.ProviderID, ref.ProviderID) && strings.EqualFold(ids.ServiceID, ref.ServiceID) {
			return NodeJSON(&inline[i])
		}
	}

	return Template(ref.ProviderID, ref.ServiceID)
}

// applyInput builds the input of one apply. It returns an error for a case
// the Go API cannot express: a variable value that is neither a string nor
// an integer (the Python API's type checks).
func applyInput(tmpl []byte, domain string, p ApplyParams, zone []dnszone.Record) (ApplyInput, error) {
	params := make(map[string]string, len(p.Params))
	for name, v := range p.Params {
		switch v := v.(type) {
		case string:
			params[name] = v
		case int:
			params[name] = strconv.Itoa(v)
		default:
			return ApplyInput{}, fmt.Errorf("parameter %s is a %T; the Go API takes strings", name, v)
		}
	}

	mode := p.Mode
	if mode == "" {
		mode = "sync"
	}

	return ApplyInput{
		Template:    tmpl,
		Zone:        slices.Clone(zone),
		Domain:      domain,
		Host:        p.Host,
		Params:      params,
		GroupIDs:    p.GroupIDs,
		Mode:        mode,
		QueryString: p.QueryString,
		DNS:         p.DNS,
	}, nil
}
