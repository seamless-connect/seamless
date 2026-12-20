package connect

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"go.seamlessconnect.org/seamless/dc/apply"
	"go.seamlessconnect.org/seamless/dc/dnszone"
	dctemplate "go.seamlessconnect.org/seamless/dc/template"
)

// preview is the data of preview.html: the changes an apply makes.
type preview struct {
	Title   string
	NoIndex bool
	// Service and ServiceProvider name the template's service and who
	// offers it.
	Service, ServiceProvider string
	// Verified says that the request's signature was verified.
	Verified bool
	// DNSProvider is the name of the DNS provider.
	DNSProvider string
	Domain      string
	// Changes are the changes by name and type.
	Changes []change
	// Summary counts the changes, such as "1 record to add, 1 to replace".
	Summary string
	// Apex says that a change is at the domain itself, which the table
	// shows as "@".
	Apex bool
	// Return is where the button sends the user back to the service, or
	// "" when the request gives no place Seamless may send them.
	Return string
}

// What a change does to a record.
const (
	changeRemove  = "remove"
	changeReplace = "replace"
	changeAdd     = "add"
)

// change is a record to add, replace or remove, as the preview shows it.
type change struct {
	// Kind is changeRemove, changeReplace or changeAdd.
	Kind string
	// Name is relative to the domain: "@" for the domain itself.
	Name, Type string
	// Current is the record in the zone now, and Proposed the record the
	// template writes. An add has no Current, a remove no Proposed.
	Current, Proposed *value
}

// value is the data and TTL of a record. TTL is "" for a record without
// one, such as a redirect.
type value struct {
	Data, TTL string
}

func newPreview(t *dctemplate.Template, dnsProvider, domain string, res *apply.Result, back string) preview {
	changes := pair(res.Deleted, res.Added, domain)

	return preview{
		Title:           "Review the changes",
		NoIndex:         true,
		Service:         t.ServiceName,
		ServiceProvider: t.ProviderName,
		Verified:        t.SyncPubKeyDomain != "", // apply.Template checked the signature
		DNSProvider:     dnsProvider,
		Domain:          domain,
		Changes:         changes,
		Summary:         summary(changes),
		Apex:            slices.ContainsFunc(changes, func(c change) bool { return c.Name == "@" }),
		Return:          back,
	}
}

// pair returns the changes of an apply to domain. A record removed and a
// record added are one replace when they are the only ones of their name
// and type, as DomainConnectApplyZone pairs them. The changes are sorted
// by name and type, a remove before an add.
func pair(deleted, added []dnszone.Record, domain string) []change {
	type key struct{ name, typ string }

	keyOf := func(rec dnszone.Record) key {
		return key{strings.ToLower(strings.TrimSuffix(rec.Name, ".")), string(rec.Type)}
	}

	count := map[key][2]int{}
	for _, rec := range deleted {
		n := count[keyOf(rec)]
		n[0]++
		count[keyOf(rec)] = n
	}

	for _, rec := range added {
		n := count[keyOf(rec)]
		n[1]++
		count[keyOf(rec)] = n
	}

	changes := make([]change, 0, len(deleted)+len(added))
	replaced := map[key]int{} // index in changes of the replace of a key

	for _, rec := range deleted {
		c := change{Kind: changeRemove, Name: relative(rec.Name, domain), Type: string(rec.Type), Current: valueOf(rec)}
		if count[keyOf(rec)] == [2]int{1, 1} {
			c.Kind = changeReplace
			replaced[keyOf(rec)] = len(changes)
		}

		changes = append(changes, c)
	}

	for _, rec := range added {
		if i, ok := replaced[keyOf(rec)]; ok {
			changes[i].Proposed = valueOf(rec)

			continue
		}

		changes = append(changes, change{Kind: changeAdd, Name: relative(rec.Name, domain), Type: string(rec.Type), Proposed: valueOf(rec)})
	}

	// A replace is alone at its name and type, and the removes come
	// before the adds, so a stable sort keeps a remove before an add.
	slices.SortStableFunc(changes, func(a, b change) int {
		return cmp.Or(
			cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)),
			cmp.Compare(a.Type, b.Type),
		)
	})

	return changes
}

func valueOf(rec dnszone.Record) *value {
	v := &value{Data: rec.Data}
	if rec.TTL > 0 {
		v.TTL = strconv.FormatUint(uint64(rec.TTL), 10)
	}

	return v
}

// relative returns name relative to domain: "@" for the domain itself, and
// the name without the domain for a name below it. Both are compared
// without regard to case.
func relative(name, domain string) string {
	name = strings.TrimSuffix(name, ".")

	switch {
	case strings.EqualFold(name, domain):
		return "@"
	case len(name) > len(domain)+1 && strings.EqualFold(name[len(name)-len(domain)-1:], "."+domain):
		return name[:len(name)-len(domain)-1]
	}

	return name
}

// summary counts changes, such as "2 records to add, 1 to replace". It is
// "" without changes.
func summary(changes []change) string {
	var parts []string

	for _, kind := range []string{changeAdd, changeReplace, changeRemove} {
		n := 0

		for _, c := range changes {
			if c.Kind == kind {
				n++
			}
		}

		if n == 0 {
			continue
		}

		part := strconv.Itoa(n) + " to " + kind
		if len(parts) == 0 {
			noun := " records"
			if n == 1 {
				noun = " record"
			}

			part = strconv.Itoa(n) + noun + " to " + kind
		}

		parts = append(parts, part)
	}

	return strings.Join(parts, ", ")
}
