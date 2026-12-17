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

// String describes the differences, one per line.
func (d ZoneDiff) String() string {
	var b strings.Builder
	for _, r := range d.Missing {
		fmt.Fprintf(&b, "missing:    %s\n", r.DNSRecord())
	}
	for _, r := range d.Unexpected {
		fmt.Fprintf(&b, "unexpected: %s\n", r)
	}
	for _, m := range d.TTL {
		fmt.Fprintf(&b, "TTL %d, want %d: %s\n", m.Got.TTL, *m.Want.TTL, m.Got)
	}

	return b.String()
}

// CompareZone compares a whole zone with the expected records by the
// comparison rules of the suite README: each expected record must match
// exactly one actual record, and no actual record may be left over.
func CompareZone(got []dnszone.Record, want []Record) ZoneDiff {
	var d ZoneDiff

	pending := map[string][]Record{}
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
// Other actual records are allowed.
func CompareContains(got []dnszone.Record, want []Record) ZoneDiff {
	keys := map[string]bool{}
	for _, g := range got {
		keys[matchKey(g)] = true
	}

	var d ZoneDiff
	for _, w := range want {
		if !keys[matchKey(w.DNSRecord())] {
			d.Missing = append(d.Missing, w)
		}
	}

	return d
}

// SPFTerms returns the terms after v=spf1 of the single SPF record at name,
// sorted. found is false when there is no SPF record at name. It returns an
// error when there are two or more.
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
		terms = strings.Fields(spf[0])[1:]
		slices.Sort(terms)
		return terms, true, nil
	default:
		return nil, true, fmt.Errorf("%d SPF records at %s: %q", len(spf), name, spf)
	}
}

// matchKey returns a string that is equal for two records exactly when the
// comparison rules count them as the same record.
func matchKey(r dnszone.Record) string {
	typ := dnszone.Type(strings.ToUpper(string(r.Type)))
	return canonicalName(r.Name) + "\x00" + string(typ) + "\x00" + canonicalData(typ, r.Data)
}

// canonicalName is CanonicalName, falling back to the lower-cased name when
// it is not a valid IDN, so that such names still compare as text.
func canonicalName(name string) string {
	if c, err := dnszone.CanonicalName(name); err == nil {
		return c
	}

	return strings.ToLower(strings.TrimSuffix(name, ".")) + "."
}

// canonicalData applies the RDATA rules of the suite README. RDATA that does
// not parse for its type is compared as text with white space collapsed.
func canonicalData(typ dnszone.Type, data string) string {
	fields := strings.Fields(data)
	text := strings.Join(fields, " ")

	switch typ {
	case dnszone.TypeA, dnszone.TypeAAAA:
		if ip, err := netip.ParseAddr(data); err == nil && ip.Is4() == (typ == dnszone.TypeA) {
			return ip.String()
		}
	case dnszone.TypeCNAME, dnszone.TypeNS, dnszone.TypeAPEXCNAME:
		if len(fields) == 1 {
			return target(fields[0])
		}
	case dnszone.TypeMX:
		if len(fields) == 2 {
			if prio, ok := number(fields[0]); ok {
				return prio + " " + target(fields[1])
			}
		}
	case dnszone.TypeSRV:
		if len(fields) == 4 {
			p, ok1 := number(fields[0])
			w, ok2 := number(fields[1])
			port, ok3 := number(fields[2])
			if ok1 && ok2 && ok3 {
				return p + " " + w + " " + port + " " + target(fields[3])
			}
		}
	case dnszone.TypeTXT:
		if s, err := dnszone.TXTText(data); err == nil {
			if isSPF(s) {
				terms := strings.Fields(s)[1:]
				slices.Sort(terms)
				return "spf\x00" + strings.Join(terms, "\x00")
			}
			return "txt\x00" + s
		}
	}

	return text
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
