package apply

import (
	"fmt"
	"slices"

	"go.seamlessconnect.org/seamless/dc/dnszone"
	"go.seamlessconnect.org/seamless/dc/spf"
	"go.seamlessconnect.org/seamless/dc/template"
)

// spfTTL is the TTL of a new SPF record from SPFM records without one.
const spfTTL = 6000

// spfRecord is the SPF record that the SPFM records at one owner name
// make.
type spfRecord struct {
	// rules are the rules of all of them, in template order.
	rules string
	// ttl is the TTL of the first of them.
	ttl uint32
	// rec is the record added for them.
	rec *record
}

// spfm merges the rules of an SPFM record into the SPF record at its host,
// or adds one (draft-05 Section 6.2). The rules of all SPFM records at a
// host are merged once, as one list, with the TTL of the first record.
func (a *applier) spfm(tr template.Record) error {
	owner, err := a.host(tr)
	if err != nil {
		return err
	}

	ttl := uint32(spfTTL)
	if tr.TTL != "" {
		if ttl, err = a.ttl(tr.TTL); err != nil {
			return err
		}
	}

	rules, err := a.substitute(tr.SPFRules)
	if err != nil {
		return err
	}

	// The SPF record is a TXT record: it cannot share its name with a
	// CNAME, in the template or in the zone.
	txt := &record{Record: dnszone.Record{Type: dnszone.TypeTXT}, owner: owner}
	if err := a.checkSelf(txt); err != nil {
		return err
	}

	a.deleteCNAMEConflicts(txt)

	if prev := a.spf[owner]; prev != nil {
		rules, ttl = prev.rules+" "+rules, prev.ttl
		a.added = slices.DeleteFunc(a.added, func(r *record) bool { return r == prev.rec })
	}

	n, err := a.mergeSPF(owner, rules, ttl)
	if err != nil {
		return err
	}

	if err := a.checkSelf(n); err != nil {
		return err
	}

	a.deleteNSAbove(owner)
	a.added = append(a.added, n)
	a.spf[owner] = &spfRecord{rules: rules, ttl: ttl, rec: n}

	return nil
}

// mergeSPF returns the SPF record at owner with rules merged in. A new
// record gets ttl and ends in "~all". A record merged from the one in the
// zone keeps its TTL, and replaces it if the merge changes it.
func (a *applier) mergeSPF(owner, rules string, ttl uint32) (*record, error) {
	terms, err := spfRules(rules)
	if err != nil {
		return nil, err
	}

	var existing []*record
	for _, z := range a.zone {
		if z.Type == dnszone.TypeTXT && z.owner == owner && z.ok && spf.IsRecord(z.text) {
			existing = append(existing, z)
		}
	}

	if len(existing) > 1 {
		return nil, fmt.Errorf("%w: more than one SPF record at %s", ErrInvalidData, owner)
	}

	if len(existing) == 0 {
		merged, err := spf.Merge(nil, terms)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidData, err)
		}

		return spfTXT(owner, ttl, spf.Record(append(merged, "~all"))), nil
	}

	z := existing[0]

	old, err := spf.ParseRecord(z.text)
	if err != nil {
		return nil, fmt.Errorf("%w: the SPF record at %s: %w", ErrInvalidData, owner, err)
	}

	merged, err := spf.Merge(old, terms)
	if err != nil {
		return nil, fmt.Errorf("%w: the SPF record at %s: %w", ErrInvalidData, owner, err)
	}

	// Unchanged, the new record is identical to the zone record, which
	// is then kept as it is.
	text := z.text
	if !slices.Equal(merged, old) {
		z.deleted = true
		text = spf.Record(merged)
	}

	n := spfTXT(owner, z.TTL, text)
	n.kept = true

	return n, nil
}

// spfRules checks the spfRules of an SPFM record and returns its terms.
func spfRules(rules string) ([]string, error) {
	if _, err := spf.ParseRules(rules); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidData, err)
	}

	return spf.Fields(rules), nil
}

func spfTXT(owner string, ttl uint32, text string) *record {
	return newRecord(dnszone.Record{Name: owner, Type: dnszone.TypeTXT, TTL: ttl, Data: dnszone.FormatTXT(text)})
}
