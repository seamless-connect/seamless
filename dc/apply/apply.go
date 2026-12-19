// Package apply applies Domain Connect templates to a DNS zone (draft-05
// Section 10): it substitutes the variables of the template records,
// checks the values, and works out which records of the zone the new
// records replace.
//
// The zone is given and returned as [dnszone.Record] values. Template
// computes the result and changes nothing itself; writing it to a DNS
// provider is up to the caller. The only lookup it makes is the public key
// of a signed request, through the resolver the caller gives.
package apply

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"go.seamlessconnect.org/seamless/dc/dnszone"
	"go.seamlessconnect.org/seamless/dc/signature"
	"go.seamlessconnect.org/seamless/dc/template"
)

// Errors returned by Template. They are wrapped with detail; test for them
// with errors.Is. An apply that fails changes nothing.
var (
	// ErrTemplate is returned for a template that cannot be applied
	// whatever the input, such as one with a host that is not a valid
	// name, or with syncBlock in the synchronous flow.
	ErrTemplate = errors.New("apply: invalid template")
	// ErrInvalidData is returned for an invalid domain or host, and for a
	// field that is invalid after variable substitution.
	ErrInvalidData = errors.New("apply: invalid data")
	// ErrMissingParameter is returned when a variable the template uses has
	// no value.
	ErrMissingParameter = errors.New("apply: missing parameter")
	// ErrHostRequired is returned for a template with hostRequired applied
	// without a host (draft-05 Section 6.1).
	ErrHostRequired = errors.New("apply: host required")
	// ErrGroupID is returned when the group ids match no template record
	// (draft-05 Section 10.3).
	ErrGroupID = errors.New("apply: group id matches no template record")
	// ErrConflict is returned for template records that conflict with each
	// other (draft-05 Section 10.4): a CNAME and another record at one
	// name, or an NS record and a record at or below its name.
	ErrConflict = errors.New("apply: template records conflict")
	// ErrSignature is returned for a request that must be signed and is
	// not validly signed (draft-05 Section 8.3.4).
	ErrSignature = errors.New("apply: invalid signature")
	// ErrUnsupported is returned for a template that needs something the
	// request does not provide: a REDIR301 or REDIR302 record without
	// Request.Redirect, or a signature to verify without
	// Request.Resolver.
	ErrUnsupported = errors.New("apply: unsupported")
)

// Request holds the inputs of one apply.
type Request struct {
	// Domain is the domain the template is applied to.
	Domain string
	// Host is the host below the domain, or "" for the apex.
	Host string
	// Params are the values of the template variables.
	Params map[string]string
	// GroupIDs limit the apply to the records of these groups and those
	// without a group (draft-05 Section 10.3). Empty ids are ignored; with
	// none, every record is applied.
	GroupIDs []string
	// Async is set for an apply in the asynchronous flow, where syncBlock
	// does not apply and a signature is optional.
	Async bool

	// Query is the query string of the apply request exactly as received,
	// without the leading '?', with sig and key. It is needed for a
	// template with syncPubKeyDomain: in the synchronous flow, and in the
	// asynchronous flow when it carries sig or key, the signature must
	// verify (draft-05 Section 8.3.4). Template checks the signature
	// only; the caller takes Params, Host and GroupIDs from the same
	// query string.
	Query string
	// Resolver looks up the public key of a signed request. A
	// *net.Resolver can be used.
	Resolver signature.Resolver

	// Redirect is how the provider serves the HTTP redirects of REDIR301
	// and REDIR302 records. A template that applies one is refused with
	// ErrUnsupported when it is nil.
	Redirect *Redirect
}

// Redirect is how a provider serves HTTP redirects.
type Redirect struct {
	// Records are added at the owner name of each redirect, such as the A
	// and AAAA records of the provider's redirect servers. Each must be an
	// A or AAAA record; its Name is not used. They are applied like
	// template records, with their own TTL: a REDIR301 or REDIR302 record
	// has only a host and a target.
	Records []dnszone.Record
}

// Result is the outcome of an apply.
type Result struct {
	// Zone is the zone after the apply.
	Zone []dnszone.Record
	// Added are the records the apply adds to the zone.
	Added []dnszone.Record
	// Deleted are the records of the zone the apply deletes.
	Deleted []dnszone.Record
}

// Template applies t to zone. The domain and host are compared without
// regard to case. On error, nothing is applied. ctx is used for the public
// key lookup of a signed request.
//
// Records that the template writes and that are already in the zone with
// the same data are kept as they are, with their TTL (draft-05 Section
// 10.4.1.3). Template keeps no record of which template wrote which
// record: it implements a provider without that state (draft-05 Section 10).
//
// A REDIR301 or REDIR302 record adds a pseudo-record of its type, with the
// target URL as its Data and no TTL, and the records of req.Redirect. It
// replaces the A, AAAA, CNAME and redirect records at its owner name.
func Template(ctx context.Context, t *template.Template, zone []dnszone.Record, req Request) (*Result, error) {
	a, err := newApplier(ctx, t, zone, req)
	if err != nil {
		return nil, err
	}

	for i, tr := range t.Records {
		if !a.active(tr) {
			continue
		}

		if err := a.add(tr); err != nil {
			return nil, fmt.Errorf("%w (template record %d)", err, i)
		}
	}

	a.share()
	a.reconcileTTLs()

	return a.result(), nil
}

// applier holds the state of one apply.
type applier struct {
	resolver

	// apex is the domain in canonical form.
	apex     string
	groups   []string
	redirect *Redirect
	zone     []*record
	added    []*record
	// spf holds, by owner name, the SPF records of SPFM template records.
	spf map[string]*spfRecord
}

// newApplier checks the template and the request, and returns the applier
// for them.
func newApplier(ctx context.Context, t *template.Template, zone []dnszone.Record, req Request) (*applier, error) {
	if t.SyncBlock && !req.Async {
		return nil, fmt.Errorf("%w: syncBlock is set and the apply is synchronous", ErrTemplate)
	}

	domain, host := strings.ToLower(req.Domain), strings.ToLower(req.Host)
	if t.HostRequired && host == "" {
		return nil, ErrHostRequired
	}

	if err := verify(ctx, t, req); err != nil {
		return nil, err
	}

	if !dnszone.ValidDomainName(domain) {
		return nil, fmt.Errorf("%w: domain %q", ErrInvalidData, req.Domain)
	}

	if host != "" && !dnszone.ValidRecordName(host, dnszone.NameOptions{}) {
		return nil, fmt.Errorf("%w: host %q", ErrInvalidData, req.Host)
	}

	a := &applier{
		resolver: resolver{domain: domain, host: host, params: req.Params},
		apex:     canonical(domain),
		redirect: req.Redirect,
		spf:      make(map[string]*spfRecord),
	}

	for _, id := range req.GroupIDs {
		if id != "" {
			a.groups = append(a.groups, id)
		}
	}

	if len(a.groups) > 0 && !slices.ContainsFunc(t.Records, func(r template.Record) bool {
		return r.GroupID != "" && slices.Contains(a.groups, r.GroupID)
	}) {
		return nil, fmt.Errorf("%w: %s", ErrGroupID, strings.Join(a.groups, ", "))
	}

	for _, r := range zone {
		a.zone = append(a.zone, newRecord(r))
	}

	return a, nil
}

// active reports whether tr is applied for the group ids of the request
// (draft-05 Section 10.3): records without a group always are.
func (a *applier) active(tr template.Record) bool {
	return len(a.groups) == 0 || tr.GroupID == "" || slices.Contains(a.groups, tr.GroupID)
}

// add builds the record of tr, marks the zone records it replaces, and
// adds it.
func (a *applier) add(tr template.Record) error {
	var (
		n   *record
		err error
	)

	switch tr.Type {
	case dnszone.TypeREDIR301, dnszone.TypeREDIR302:
		return a.redir(tr)
	case template.TypeSPFM:
		return a.spfm(tr)
	case dnszone.TypeSRV:
		n, err = a.srv(tr)
	default:
		n, err = a.build(tr)
	}

	if err != nil {
		return err
	}

	return a.place(n, tr)
}

// place checks n, built from tr, against the records the template already
// adds, marks the zone records it replaces, and adds it.
func (a *applier) place(n *record, tr template.Record) error {
	if err := a.checkSelf(n); err != nil {
		return err
	}

	a.deleteConflicts(n, tr)
	a.added = append(a.added, n)

	return nil
}

// share keeps the zone records that a new record is identical to instead
// of replacing them, and drops those new records (draft-05 Section
// 10.4.1.3).
func (a *applier) share() {
	a.added = slices.DeleteFunc(a.added, func(n *record) bool {
		i := slices.IndexFunc(a.zone, n.identical)
		if i < 0 {
			return false
		}

		a.zone[i].deleted = false

		return true
	})
}

// rrset identifies a resource record set: the records of one type at one
// owner name.
type rrset struct {
	typ   dnszone.Type
	owner string
}

// reconcileTTLs gives the records of each RRset the apply adds to one TTL
// (draft-05 Section 10.2): the lowest TTL of the zone records the RRset
// keeps, or else the lowest TTL of the new records. Zone records keep
// their TTL, and so do SPF records merged from one.
func (a *applier) reconcileTTLs() {
	existing := make(map[rrset]uint32)
	for _, z := range a.zone {
		if !z.deleted && !z.Type.Redirect() {
			lowest(existing, rrset{z.Type, z.owner}, z.TTL)
		}
	}

	// A record that kept the TTL of a zone record counts as one.
	for _, n := range a.added {
		if n.kept {
			lowest(existing, rrset{n.Type, n.owner}, n.TTL)
		}
	}

	added := make(map[rrset]uint32)
	for _, n := range a.added {
		k := rrset{n.Type, n.owner}
		if _, ok := existing[k]; !ok && !n.Type.Redirect() {
			lowest(added, k, n.TTL)
		}
	}

	for _, n := range a.added {
		k := rrset{n.Type, n.owner}
		if n.kept {
			continue
		}

		if ttl, ok := existing[k]; ok {
			n.TTL = ttl
		} else if ttl, ok := added[k]; ok {
			n.TTL = ttl
		}
	}
}

// lowest sets ttls[k] to ttl if it is lower or ttls has no k.
func lowest(ttls map[rrset]uint32, k rrset, ttl uint32) {
	if old, ok := ttls[k]; !ok || ttl < old {
		ttls[k] = ttl
	}
}

// result returns the outcome of the apply.
func (a *applier) result() *Result {
	res := &Result{Added: make([]dnszone.Record, 0, len(a.added))}
	for _, z := range a.zone {
		if z.deleted {
			res.Deleted = append(res.Deleted, z.Record)
		} else {
			res.Zone = append(res.Zone, z.Record)
		}
	}

	for _, n := range a.added {
		res.Added = append(res.Added, n.Record)
	}

	res.Zone = append(res.Zone, res.Added...)

	return res
}
