package compliance

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"go.seamlessconnect.org/seamless/dc/dnszone"
)

// Record is a record as the suite writes it. TTL is nil when the suite gives
// none: for redirect pseudo-records, and in expectations that do not check
// the TTL.
type Record struct {
	Name  string       `yaml:"name"`
	Type  dnszone.Type `yaml:"type"`
	TTL   *uint32      `yaml:"ttl"`
	RData string       `yaml:"rdata"`
}

// DNSRecord converts r to the record model. A missing TTL becomes zero.
func (r Record) DNSRecord() dnszone.Record {
	var ttl uint32
	if r.TTL != nil {
		ttl = *r.TTL
	}

	return dnszone.Record{Name: r.Name, Type: r.Type, TTL: ttl, Data: r.RData}
}

// DNSRecords converts a suite zone to the record model.
func DNSRecords(zone []Record) []dnszone.Record {
	out := make([]dnszone.Record, len(zone))
	for i, r := range zone {
		out[i] = r.DNSRecord()
	}

	return out
}

// ZoneDiff is the result of comparing an actual zone with expected records.
type ZoneDiff struct {
	// Missing lists expected records that no actual record matches.
	Missing []Record
	// Unexpected lists actual records that no expected record matches.
	Unexpected []dnszone.Record
	// TTL lists records that match apart from their TTL. The suite counts
	// these as warnings, not failures.
	TTL []TTLMismatch
}

// TTLMismatch is an actual record that matches an expected one except for
// its TTL.
type TTLMismatch struct {
	Got  dnszone.Record
	Want Record
}

// OK reports whether the zones match, TTL warnings aside.
func (d ZoneDiff) OK() bool {
	return len(d.Missing) == 0 && len(d.Unexpected) == 0
}

// String describes the differences, one per line, TTL warnings included.
func (d ZoneDiff) String() string {
	var b strings.Builder
	for _, r := range d.Missing {
		fmt.Fprintf(&b, "missing:    %s\n", r.DNSRecord())
	}

	for _, r := range d.Unexpected {
		fmt.Fprintf(&b, "unexpected: %s\n", r)
	}

	for _, w := range d.Warnings() {
		b.WriteString(w + "\n")
	}

	return b.String()
}

// Warnings describes the TTL mismatches, one per element.
func (d ZoneDiff) Warnings() []string {
	out := make([]string, len(d.TTL))
	for i, m := range d.TTL {
		out[i] = fmt.Sprintf("TTL %d, want %d: %s", m.Got.TTL, *m.Want.TTL, m.Got)
	}

	return out
}

// CompareZone compares a whole zone with the expected records by the
// comparison rules of the suite README: each expected record must match
// exactly one actual record, and no actual record may be left over.
func CompareZone(got []dnszone.Record, want []Record) ZoneDiff {
	var d ZoneDiff

	pending := map[recordKey][]Record{}
	for _, w := range want {
		k := matchKey(w.DNSRecord())
		pending[k] = append(pending[k], w)
	}

	for _, g := range got {
		k := matchKey(g)
		ws := pending[k]
		if len(ws) == 0 {
			d.Unexpected = append(d.Unexpected, g)
			continue
		}

		w := ws[0]
		pending[k] = ws[1:]
		if w.TTL != nil && *w.TTL != g.TTL {
			d.TTL = append(d.TTL, TTLMismatch{Got: g, Want: w})
		}
	}

	for _, w := range want {
		k := matchKey(w.DNSRecord())
		if len(pending[k]) > 0 {
			d.Missing = append(d.Missing, pending[k][0])
			pending[k] = pending[k][1:]
		}
	}

	return d
}

// CompareContains checks that every expected record matches an actual one.
// Other actual records are allowed. An expected record whose matches all
// have another TTL gives a TTL warning.
func CompareContains(got []dnszone.Record, want []Record) ZoneDiff {
	byKey := map[recordKey][]dnszone.Record{}
	for _, g := range got {
		k := matchKey(g)
		byKey[k] = append(byKey[k], g)
	}

	var d ZoneDiff
	for _, w := range want {
		gs := byKey[matchKey(w.DNSRecord())]
		if len(gs) == 0 {
			d.Missing = append(d.Missing, w)
			continue
		}

		sameTTL := func(g dnszone.Record) bool { return g.TTL == *w.TTL }
		if w.TTL != nil && !slices.ContainsFunc(gs, sameTTL) {
			d.TTL = append(d.TTL, TTLMismatch{Got: gs[0], Want: w})
		}
	}

	return d
}

// SPFTerms returns the set of terms after v=spf1 of the single SPF record at
// name, sorted and without repeats. found is false when there is no SPF
// record at name. It returns an error when there are two or more.
func SPFTerms(got []dnszone.Record, name string) (terms []string, found bool, err error) {
	owner := canonicalName(name)

	var spf []string
	for _, r := range got {
		if r.Type != dnszone.TypeTXT || canonicalName(r.Name) != owner {
			continue
		}

		text, err := dnszone.TXTText(r.Data)
		if err == nil && isSPF(text) {
			spf = append(spf, text)
		}
	}

	switch len(spf) {
	case 0:
		return nil, false, nil
	case 1:
		return termSet(strings.Fields(spf[0])[1:]), true, nil
	default:
		return nil, true, fmt.Errorf("%d SPF records at %s: %q", len(spf), name, spf)
	}
}

// termSet returns terms sorted and without repeats, as a set compares.
func termSet(terms []string) []string {
	terms = slices.Clone(terms)
	slices.Sort(terms)

	return slices.Compact(terms)
}

// recordKey is equal for two records exactly when the comparison rules count
// them as the same record.
type recordKey struct {
	name string
	typ  dnszone.Type
	form string // how data was canonicalised: "spf", "txt" or "text"
	data string
}

func matchKey(r dnszone.Record) recordKey {
	typ := dnszone.Type(strings.ToUpper(string(r.Type)))
	form, data := canonicalData(typ, r.Data)

	return recordKey{name: canonicalName(r.Name), typ: typ, form: form, data: data}
}

// canonicalName is CanonicalName, falling back to the lower-cased name when
// it is not a valid IDN, so that such names still compare as text.
func canonicalName(name string) string {
	if c, err := dnszone.CanonicalName(name); err == nil {
		return c
	}

	return strings.ToLower(strings.TrimSuffix(name, ".")) + "."
}

// canonicalData applies the RDATA rules of the suite README and says which
// form the result is in. RDATA that does not parse for its type is compared
// as text with white space collapsed.
func canonicalData(typ dnszone.Type, data string) (form, canonical string) {
	fields := strings.Fields(data)

	switch typ {
	case dnszone.TypeA, dnszone.TypeAAAA:
		if ip, err := netip.ParseAddr(data); err == nil && ip.Is4() == (typ == dnszone.TypeA) {
			return "text", ip.String()
		}
	case dnszone.TypeCNAME, dnszone.TypeNS, dnszone.TypeAPEXCNAME:
		if len(fields) == 1 {
			return "text", target(fields[0])
		}
	case dnszone.TypeMX:
		if len(fields) == 2 {
			if prio, ok := number(fields[0]); ok {
				return "text", prio + " " + target(fields[1])
			}
		}
	case dnszone.TypeSRV:
		if len(fields) == 4 {
			p, ok1 := number(fields[0])
			w, ok2 := number(fields[1])
			port, ok3 := number(fields[2])
			if ok1 && ok2 && ok3 {
				return "text", p + " " + w + " " + port + " " + target(fields[3])
			}
		}
	case dnszone.TypeTXT:
		if s, err := dnszone.TXTText(data); err == nil {
			if isSPF(s) {
				return "spf", quoteAll(termSet(strings.Fields(s)[1:]))
			}

			return "txt", s
		}
	}

	return "text", strings.Join(fields, " ")
}

// quoteAll joins strings as Go-quoted strings, so that no two different
// lists give the same result.
func quoteAll(strs []string) string {
	var b strings.Builder
	for _, s := range strs {
		b.WriteString(strconv.Quote(s))
	}

	return b.String()
}

func target(name string) string {
	if name == "." {
		return "."
	}

	return canonicalName(name)
}

// number returns the decimal form of an unsigned integer field.
func number(s string) (string, bool) {
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return "", false
	}

	return strconv.FormatUint(n, 10), true
}

// isSPF reports whether TXT text is an SPF record: "v=spf1", or text that
// starts with "v=spf1 ".
func isSPF(text string) bool {
	return strings.EqualFold(text, "v=spf1") ||
		len(text) > 7 && strings.EqualFold(text[:7], "v=spf1 ")
}
