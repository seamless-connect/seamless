package compliance

import (
	"testing"

	"go.yaml.in/yaml/v3"

	"go.seamlessconnect.org/seamless/dc/dnszone"
)

// TestApplyCasesLoad checks that every apply case decodes and gives an
// apply input: its template resolves and its parameters convert.
func TestApplyCasesLoad(t *testing.T) {
	t.Parallel()

	skipped := 0
	for _, c := range Cases[ApplyCase](t, Apply) {
		if _, ok := suiteIssues[c.ID]; ok {
			continue
		}

		tmpl, err := caseTemplate(c.Input.Template, c.Input.TemplateRef, nil)
		if err != nil {
			t.Errorf("%s: %v", c.ID, err)
			continue
		}

		if _, err := applyInput(tmpl, c.Input.Domain, c.Input.ApplyParams, nil); err != nil {
			skipped++
		}
	}

	// Two cases pass a bool and a float as variable values, which the Go
	// API cannot express.
	if skipped != 2 {
		t.Errorf("%d cases cannot be expressed in the Go API, want 2", skipped)
	}
}

// TestSuiteIssuesExist keeps the list of suite issues current: an entry
// whose case is gone from the suite fails here.
func TestSuiteIssuesExist(t *testing.T) {
	t.Parallel()

	ids := map[string]bool{}
	for _, c := range Cases[ApplyCase](t, Apply) {
		ids[c.ID] = true
	}

	for _, c := range Cases[ApplySequenceCase](t, ApplySequence) {
		ids[c.ID] = true
	}

	for id := range suiteIssues {
		if !ids[id] {
			t.Errorf("suite issue for %s, which is not in the suite", id)
		}
	}
}

func TestApplySequenceCasesLoad(t *testing.T) {
	t.Parallel()

	for _, c := range Cases[ApplySequenceCase](t, ApplySequence) {
		for i, step := range c.Input.Steps {
			if _, err := caseTemplate(yaml.Node{}, &step.TemplateRef, c.Input.Templates); err != nil {
				t.Errorf("%s step %d: %v", c.ID, i+1, err)
			}
		}
	}
}

func rec(name string, typ dnszone.Type, ttl uint32, data string) dnszone.Record {
	return dnszone.Record{Name: name, Type: typ, TTL: ttl, Data: data}
}

// want returns an expected record with a TTL of 300.
func want(name string, typ dnszone.Type, data string) Record {
	ttl := uint32(300)
	return Record{Name: name, Type: typ, TTL: &ttl, RData: data}
}

func TestCompareZoneRules(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		got  dnszone.Record
		want Record
	}{
		{"name case and trailing dot", rec("WWW.Example.com", "A", 300, "192.0.2.1"), want("www.example.com.", "A", "192.0.2.1")},
		{"IDN owner", rec("bücher.example.com.", "A", 300, "192.0.2.1"), want("xn--bcher-kva.example.com.", "A", "192.0.2.1")},
		{"type case", rec("example.com.", "a", 300, "192.0.2.1"), want("example.com.", "A", "192.0.2.1")},
		{"IPv6 canonical form", rec("example.com.", "AAAA", 300, "2001:DB8:0:0::1"), want("example.com.", "AAAA", "2001:db8::1")},
		{"CNAME target", rec("www.example.com.", "CNAME", 300, "Target.Example.NET"), want("www.example.com.", "CNAME", "target.example.net.")},
		{"IDN target", rec("www.example.com.", "CNAME", 300, "bücher.example.net."), want("www.example.com.", "CNAME", "xn--bcher-kva.example.net.")},
		{"MX numbers", rec("example.com.", "MX", 300, "010  MX.example.net."), want("example.com.", "MX", "10 mx.example.net.")},
		{"SRV numbers", rec("_sip._tcp.example.com.", "SRV", 300, "10 020 5060 sip.example.net"), want("_sip._tcp.example.com.", "SRV", "10 20 5060 sip.example.net.")},
		{"TXT split", rec("example.com.", "TXT", 300, `"hello " "world"`), want("example.com.", "TXT", `"hello world"`)},
		{"SPF term order", rec("example.com.", "TXT", 300, `"v=spf1 include:b.example include:a.example ~all"`), want("example.com.", "TXT", `"v=spf1 include:a.example include:b.example ~all"`)},
		{"other RDATA white space", rec("example.com.", "CAA", 300, `0  issue   "ca.example.net"`), want("example.com.", "CAA", `0 issue "ca.example.net"`)},
		{"RDATA that does not parse", rec("example.com.", "A", 300, "abc"), want("example.com.", "A", "abc")},
	}

	for _, tt := range tests {
		if d := CompareZone([]dnszone.Record{tt.got}, []Record{tt.want}); !d.OK() || len(d.TTL) > 0 {
			t.Errorf("%s: differs:\n%s", tt.name, d)
		}
	}

	mismatches := []struct {
		name string
		got  dnszone.Record
		want Record
	}{
		{"different address", rec("example.com.", "A", 300, "192.0.2.1"), want("example.com.", "A", "192.0.2.2")},
		{"TXT text case", rec("example.com.", "TXT", 300, `"Hello"`), want("example.com.", "TXT", `"hello"`)},
		{"SPF terms", rec("example.com.", "TXT", 300, `"v=spf1 ~all"`), want("example.com.", "TXT", `"v=spf1 -all"`)},
		{"IPv4 as AAAA", rec("example.com.", "AAAA", 300, "192.0.2.1"), want("example.com.", "A", "192.0.2.1")},
	}

	for _, tt := range mismatches {
		if d := CompareZone([]dnszone.Record{tt.got}, []Record{tt.want}); d.OK() {
			t.Errorf("%s: matched", tt.name)
		}
	}
}

func TestCompareZoneCounts(t *testing.T) {
	t.Parallel()

	a := rec("example.com.", "A", 300, "192.0.2.1")
	wantA := want("example.com.", "A", "192.0.2.1")

	if d := CompareZone([]dnszone.Record{a, a}, []Record{wantA}); len(d.Unexpected) != 1 {
		t.Errorf("duplicate actual record: %+v", d)
	}

	if d := CompareZone([]dnszone.Record{a}, []Record{wantA, wantA}); len(d.Missing) != 1 {
		t.Errorf("duplicate expected record: %+v", d)
	}

	if d := CompareZone(nil, nil); !d.OK() {
		t.Errorf("empty zones differ: %+v", d)
	}
}

func TestCompareZoneTTL(t *testing.T) {
	t.Parallel()

	got := []dnszone.Record{rec("example.com.", "A", 600, "192.0.2.1")}

	d := CompareZone(got, []Record{want("example.com.", "A", "192.0.2.1")})
	if !d.OK() || len(d.TTL) != 1 {
		t.Errorf("TTL difference: OK %v, %d warnings; want OK with 1 warning", d.OK(), len(d.TTL))
	}

	noTTL := Record{Name: "example.com.", Type: "A", RData: "192.0.2.1"}
	if d := CompareZone(got, []Record{noTTL}); !d.OK() || len(d.TTL) != 0 {
		t.Errorf("expected record without TTL: %+v", d)
	}
}

func TestCompareContains(t *testing.T) {
	t.Parallel()

	got := []dnszone.Record{
		rec("example.com.", "A", 300, "192.0.2.1"),
		rec("www.example.com.", "A", 300, "192.0.2.2"),
	}

	if d := CompareContains(got, []Record{want("example.com.", "A", "192.0.2.1")}); !d.OK() {
		t.Errorf("subset: %s", d)
	}

	if d := CompareContains(got, []Record{want("example.com.", "A", "192.0.2.9")}); d.OK() {
		t.Error("absent record: OK")
	}
}

func TestSPFTerms(t *testing.T) {
	t.Parallel()

	zone := []dnszone.Record{
		rec("example.com.", "TXT", 300, `"v=spf1 include:b.example " "include:a.example ~all"`),
		rec("example.com.", "TXT", 300, `"google-site-verification=abc"`),
		rec("two.example.com.", "TXT", 300, `"v=spf1 ~all"`),
		rec("two.example.com.", "TXT", 300, `"v=spf1 -all"`),
	}

	terms, found, err := SPFTerms(zone, "Example.com")
	if err != nil || !found || len(terms) != 3 || terms[0] != "include:a.example" {
		t.Errorf("SPFTerms = %q, %v, %v", terms, found, err)
	}

	if _, found, err := SPFTerms(zone, "none.example.com."); found || err != nil {
		t.Errorf("no SPF record: found %v, err %v", found, err)
	}

	if _, _, err := SPFTerms(zone, "two.example.com."); err == nil {
		t.Error("two SPF records: no error")
	}

	if p := checkSPF(zone, "example.com.", nil); p == "" {
		t.Error("checkSPF: an SPF record where none is wanted passed")
	}

	if p := checkSPF(zone, "none.example.com.", nil); p != "" {
		t.Errorf("checkSPF: %s", p)
	}

	if p := checkSPF(zone, "example.com.", &[]string{"~all", "include:a.example", "include:b.example"}); p != "" {
		t.Errorf("checkSPF: %s", p)
	}
}

func TestCompareContainsTTL(t *testing.T) {
	t.Parallel()

	got := []dnszone.Record{rec("example.com.", "A", 600, "192.0.2.1")}
	if d := CompareContains(got, []Record{want("example.com.", "A", "192.0.2.1")}); !d.OK() || len(d.TTL) != 1 {
		t.Errorf("TTL difference: %+v; want OK with 1 warning", d)
	}

	got = append(got, rec("example.com.", "A", 300, "192.0.2.1"))
	if d := CompareContains(got, []Record{want("example.com.", "A", "192.0.2.1")}); !d.OK() || len(d.TTL) != 0 {
		t.Errorf("one match with the right TTL: %+v; want no warning", d)
	}
}

func TestSPFTermsAreASet(t *testing.T) {
	t.Parallel()

	zone := []dnszone.Record{rec("example.com.", "TXT", 300, `"v=spf1 include:a.example include:a.example ~all"`)}
	if p := checkSPF(zone, "example.com.", &[]string{"include:a.example", "~all"}); p != "" {
		t.Errorf("repeated term: %s", p)
	}

	if p := checkSPF(zone, "example.com.", &[]string{"~all", "include:a.example", "~all"}); p != "" {
		t.Errorf("repeated expected term: %s", p)
	}

	d := CompareZone(zone, []Record{want("example.com.", "TXT", `"v=spf1 ~all include:a.example"`)})
	if !d.OK() {
		t.Errorf("repeated term in a zone: %s", d)
	}
}

func TestSPFTermsDoNotCollide(t *testing.T) {
	t.Parallel()

	// "a\000b" is one term holding a NUL octet; "a b" is two terms.
	got := []dnszone.Record{rec("example.com.", "TXT", 300, `"v=spf1 a\000b"`)}
	if d := CompareZone(got, []Record{want("example.com.", "TXT", `"v=spf1 a b"`)}); d.OK() {
		t.Error("one term with a NUL matched two terms")
	}

	// A TXT text that spells the key of an SPF record stays a TXT record.
	got = []dnszone.Record{rec("example.com.", "TXT", 300, `"\"a\"\"b\""`)}
	if d := CompareZone(got, []Record{want("example.com.", "TXT", `"v=spf1 a b"`)}); d.OK() {
		t.Error("plain TXT matched an SPF record")
	}
}

func TestCheckApplyWarnings(t *testing.T) {
	t.Parallel()

	got := []dnszone.Record{rec("example.com.", "A", 600, "192.0.2.1")}
	zone := []Record{want("example.com.", "A", "192.0.2.1")}

	for name, exp := range map[string]*Expect{
		"zone":     {Outcome: "success", Zone: &zone},
		"contains": {Outcome: "success", Contains: &zone},
	} {
		r := CheckApply(exp, got, nil)
		if !r.OK() || len(r.Warnings) != 1 {
			t.Errorf("%s: problems %q, warnings %q; want 1 warning and no problem", name, r.Problems, r.Warnings)
		}
	}
}
