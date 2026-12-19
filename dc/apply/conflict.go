package apply

import (
	"fmt"
	"slices"
	"strings"

	"go.seamlessconnect.org/seamless/dc/dnszone"
	"go.seamlessconnect.org/seamless/dc/template"
)

// The conflict rules of draft-05 Section 10.4.

// replaces lists, for a new record of a type, the types of the zone records
// at its owner name that it replaces.
var replaces = map[dnszone.Type][]dnszone.Type{
	dnszone.TypeA:         {dnszone.TypeA, dnszone.TypeAAAA, dnszone.TypeCNAME, dnszone.TypeREDIR301, dnszone.TypeREDIR302},
	dnszone.TypeAAAA:      {dnszone.TypeA, dnszone.TypeAAAA, dnszone.TypeCNAME, dnszone.TypeREDIR301, dnszone.TypeREDIR302},
	dnszone.TypeMX:        {dnszone.TypeMX, dnszone.TypeCNAME},
	dnszone.TypeCNAME:     {dnszone.TypeA, dnszone.TypeAAAA, dnszone.TypeCNAME, dnszone.TypeMX, dnszone.TypeTXT, dnszone.TypeREDIR301, dnszone.TypeREDIR302},
	dnszone.TypeAPEXCNAME: {dnszone.TypeA, dnszone.TypeAAAA, dnszone.TypeCNAME, dnszone.TypeMX, dnszone.TypeTXT, dnszone.TypeREDIR301, dnszone.TypeREDIR302},
	dnszone.TypeREDIR301:  {dnszone.TypeA, dnszone.TypeAAAA, dnszone.TypeCNAME, dnszone.TypeREDIR301, dnszone.TypeREDIR302},
	dnszone.TypeREDIR302:  {dnszone.TypeA, dnszone.TypeAAAA, dnszone.TypeCNAME, dnszone.TypeREDIR301, dnszone.TypeREDIR302},
}

// coexists reports whether typ may share an owner name with a CNAME: the
// DNSSEC types of RFC 2181 Section 10.1 and RFC 4035 Section 2.5.
func coexists(typ dnszone.Type) bool {
	return typ == "RRSIG" || typ == "NSEC" || typ == "KEY"
}

// cnameLike reports whether typ is a CNAME or an APEXCNAME.
func cnameLike(typ dnszone.Type) bool {
	return typ == dnszone.TypeCNAME || typ == dnszone.TypeAPEXCNAME
}

// checkSelf returns an error if n conflicts with a record the template
// already adds: a CNAME and another record at one owner name, or an NS
// record and another record at or below its name.
func (a *applier) checkSelf(n *record) error {
	for _, o := range a.added {
		if a.conflict(n, o) {
			return fmt.Errorf("%w: %s %s and %s %s", ErrConflict, n.Type, n.owner, o.Type, o.owner)
		}
	}

	return nil
}

func (a *applier) conflict(n, o *record) bool {
	if (cnameLike(n.Type) || cnameLike(o.Type)) && n.owner == o.owner {
		apex := n.Type == dnszone.TypeAPEXCNAME || o.Type == dnszone.TypeAPEXCNAME
		if apex || !coexists(n.Type) && !coexists(o.Type) {
			return true
		}
	}

	if n.Type == dnszone.TypeNS && o.Type != dnszone.TypeNS && atOrBelow(o.owner, n.owner, a.apex) {
		return true
	}

	return o.Type == dnszone.TypeNS && n.Type != dnszone.TypeNS && atOrBelow(n.owner, o.owner, a.apex)
}

// deleteConflicts marks the zone records that n, built from tr, replaces.
func (a *applier) deleteConflicts(n *record, tr template.Record) {
	switch n.Type {
	case dnszone.TypeTXT:
		a.deleteTXT(n, tr)
	case dnszone.TypeSRV:
		a.deleteWhere(func(z *record) bool { return z.Type == dnszone.TypeSRV && z.owner == n.owner })
	case dnszone.TypeNS:
		a.deleteWhere(func(z *record) bool { return atOrBelow(z.owner, n.owner, a.apex) })
	default:
		if types, ok := replaces[n.Type]; ok {
			a.deleteWhere(func(z *record) bool { return z.owner == n.owner && slices.Contains(types, z.Type) })
		}
	}

	if n.Type != dnszone.TypeNS {
		a.deleteNSAbove(n.owner)
	}

	a.deleteCNAMEConflicts(n)
}

// deleteTXT marks the CNAME at the owner name of n, and the TXT records
// there that the txtConflictMatchingMode of tr selects.
func (a *applier) deleteTXT(n *record, tr template.Record) {
	a.deleteWhere(func(z *record) bool {
		if z.owner != n.owner {
			return false
		}

		switch z.Type {
		case dnszone.TypeCNAME:
			return true
		case dnszone.TypeTXT:
			switch tr.TXTConflictMatchingMode {
			case "All":
				return true
			case "Prefix":
				return z.ok && strings.HasPrefix(z.text, tr.TXTConflictMatchingPrefix)
			}
		}

		return false
	})
}

// deleteNSAbove marks the NS records at owner or above it: a record below
// a delegation replaces it. The apex is never a delegation.
func (a *applier) deleteNSAbove(owner string) {
	if owner == a.apex {
		return
	}

	a.deleteWhere(func(z *record) bool {
		return z.Type == dnszone.TypeNS && atOrBelow(owner, z.owner, a.apex)
	})
}

// deleteCNAMEConflicts marks the zone records at the owner name of n that
// cannot coexist with it: every other record if n is a CNAME, and a CNAME
// otherwise (RFC 2181 Section 10.1).
func (a *applier) deleteCNAMEConflicts(n *record) {
	if n.Type == dnszone.TypeAPEXCNAME || n.Type.Redirect() || coexists(n.Type) {
		return
	}

	a.deleteWhere(func(z *record) bool {
		if coexists(z.Type) || n.Type != dnszone.TypeCNAME && z.Type != dnszone.TypeCNAME {
			return false
		}

		return z.owner == n.owner
	})
}

// deleteWhere marks the zone records for which match is true.
func (a *applier) deleteWhere(match func(*record) bool) {
	for _, z := range a.zone {
		if match(z) {
			z.deleted = true
		}
	}
}
