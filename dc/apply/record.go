package apply

import (
	"net/netip"
	"strconv"
	"strings"

	"go.seamlessconnect.org/seamless/dc/dnszone"
)

// record is a record of the apply: one of the zone or one the template
// adds. It holds what the conflict rules and the identical-record check
// compare.
type record struct {
	dnszone.Record

	// owner is the owner name in canonical form (see canonical). For SRV it
	// includes service and protocol.
	owner string
	// value is the RDATA in the form records are compared in: domain names
	// in canonical form, numbers without leading zeros and TXT as its text.
	value string
	// text is the text of a TXT record, and ok reports whether its RDATA
	// could be read.
	text string
	ok   bool

	// deleted marks a zone record the apply deletes.
	deleted bool
	// kept marks a new record with the TTL of the zone record it replaces:
	// an SPF record merged from one.
	kept bool
}

// newRecord returns r with its comparison forms.
func newRecord(r dnszone.Record) *record {
	rec := &record{Record: r, owner: canonical(r.Name)}
	rec.value, rec.ok = compareForm(r.Type, r.Data)

	if r.Type == dnszone.TypeTXT && rec.ok {
		rec.text = rec.value
	}

	return rec
}

// identical reports whether r and o are the same record apart from the TTL
// (draft-05 Section 10.4.1.3): same type, owner and data.
func (r *record) identical(o *record) bool {
	return r.Type == o.Type && r.owner == o.owner && r.ok && o.ok && r.value == o.value
}

// canonical returns name in the form names are compared in: lower case,
// A-labels and a trailing dot. A name without an A-label form is only
// lowered.
func canonical(name string) string {
	if c, err := dnszone.CanonicalName(name); err == nil {
		return c
	}

	return strings.ToLower(strings.TrimSuffix(name, ".")) + "."
}

// compareForm returns the form data of a typ record is compared in, and
// whether data could be read. Types whose RDATA this package does not know
// are compared as written.
func compareForm(typ dnszone.Type, data string) (string, bool) {
	switch typ {
	case dnszone.TypeA, dnszone.TypeAAAA:
		return address(data), true
	case dnszone.TypeCNAME, dnszone.TypeNS, dnszone.TypeAPEXCNAME:
		return canonical(data), true
	case dnszone.TypeTXT:
		text, err := dnszone.TXTText(data)

		return text, err == nil
	case dnszone.TypeMX:
		return numbersAndTarget(data, 1)
	case dnszone.TypeSRV:
		return numbersAndTarget(data, 3)
	}

	return data, true
}

// address returns an IP address in canonical form, so that two ways of
// writing one address compare equal, or data lowered if it is not one.
func address(data string) string {
	if addr, err := netip.ParseAddr(data); err == nil {
		return addr.String()
	}

	return strings.ToLower(data)
}

// numbersAndTarget returns the compared form of RDATA made of n numbers
// and a domain name, as in MX and SRV.
func numbersAndTarget(data string, n int) (string, bool) {
	fields := strings.Fields(data)
	if len(fields) != n+1 {
		return "", false
	}

	for i, f := range fields[:n] {
		v, err := strconv.ParseUint(f, 10, 16)
		if err != nil {
			return "", false
		}

		fields[i] = strconv.FormatUint(v, 10)
	}

	fields[n] = canonical(fields[n])

	return strings.Join(fields, " "), true
}

// atOrBelow reports whether owner is ancestor or a name below it. The
// apex counts as a name on its own: the delegation rules never reach past
// it, so nothing is below it.
func atOrBelow(owner, ancestor, apex string) bool {
	if ancestor == apex {
		return owner == apex
	}

	return owner == ancestor || strings.HasSuffix(owner, "."+ancestor)
}
