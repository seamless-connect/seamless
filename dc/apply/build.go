package apply

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"go.seamlessconnect.org/seamless/dc/dnszone"
	"go.seamlessconnect.org/seamless/dc/template"
)

// Name checks of the fields that hold names (draft-05 Section 6.2).
var (
	// literalHost checks a host written in the template without variables:
	// it may start with a wildcard label and end with a dot.
	literalHost = nameCheck(dnszone.NameOptions{Wildcard: true, TrailingDot: true})
	// literalName checks an SRV name, pointsTo or target written in the
	// template without variables.
	literalName = nameCheck(dnszone.NameOptions{TrailingDot: true})
	// hostName checks a resolved host: a name that may start with a
	// wildcard label.
	hostName = nameCheck(dnszone.NameOptions{Wildcard: true})
	// targetName checks a resolved pointsTo or target.
	targetName = literalName
)

func nameCheck(opts dnszone.NameOptions) func(string) bool {
	return func(name string) bool { return dnszone.ValidRecordName(name, opts) }
}

// build returns the record of tr, of any type but SRV, with its variables
// substituted and its values checked.
func (a *applier) build(tr template.Record) (*record, error) {
	name, err := a.host(tr)
	if err != nil {
		return nil, err
	}

	data, err := a.data(tr)
	if err != nil {
		return nil, err
	}

	if tr.Type == dnszone.TypeMX {
		priority, err := a.number("priority", tr.Priority, maxUint16)
		if err != nil {
			return nil, err
		}

		data = strconv.FormatUint(priority, 10) + " " + data
	}

	ttl, err := a.ttl(tr.TTL)
	if err != nil {
		return nil, err
	}

	return newRecord(dnszone.Record{Name: name, Type: tr.Type, TTL: ttl, Data: data}), nil
}

// host resolves and checks the host of tr, and returns the owner name.
func (a *applier) host(tr template.Record) (string, error) {
	if tr.Type == dnszone.TypeAPEXCNAME {
		if tr.Host != "" && tr.Host != "@" {
			return "", fmt.Errorf("%w: APEXCNAME host %q is not @", ErrInvalidData, tr.Host)
		}

		return canonical(a.domain), nil
	}

	host, err := a.nameField("host", tr.Host, literalHost)
	if err != nil {
		return "", err
	}

	valid := host == "@" || hostName(host)
	if tr.Type == dnszone.TypeCNAME {
		valid = hostName(host)
	}

	if !valid {
		return "", fmt.Errorf("%w: %s host %q (from %q)", ErrInvalidData, tr.Type, host, tr.Host)
	}

	return ownerName(a.absolute(host))
}

// ownerName returns owner in canonical form, or an error if it is longer
// than a domain name may be (RFC 1035 Section 2.3.4). The host and the
// domain are checked on their own, but together they can be too long.
func ownerName(owner string) (string, error) {
	c := canonical(owner)
	if len(c)-1 > dnszone.MaxNameLen {
		return "", fmt.Errorf("%w: owner %q is longer than %d octets", ErrInvalidData, owner, dnszone.MaxNameLen)
	}

	return c, nil
}

// nameField resolves a host or SRV name field relative to the domain. A
// value written without variables must pass literalOK, and "@" may only
// be written as is, not come from a variable.
func (a *applier) nameField(field, s string, literalOK func(string) bool) (string, error) {
	if err := checkLiteral(field, s, literalOK); err != nil {
		return "", err
	}

	if s != "@" {
		v, err := a.substitute(s)
		if err != nil {
			return "", err
		}

		if v == "@" {
			return "", fmt.Errorf("%w: %s %q is @ from a variable", ErrInvalidData, field, s)
		}
	}

	return a.name(s)
}

// data returns the RDATA of tr, of any type but SRV and without the MX
// priority.
func (a *applier) data(tr template.Record) (string, error) {
	switch tr.Type {
	case dnszone.TypeA, dnszone.TypeAAAA:
		return a.address(tr)
	case dnszone.TypeCNAME, dnszone.TypeNS, dnszone.TypeMX, dnszone.TypeAPEXCNAME:
		if tr.Type == dnszone.TypeNS && tr.PointsTo == "@" {
			return "", fmt.Errorf("%w: NS pointsTo @ delegates the name to itself", ErrInvalidData)
		}

		return a.targetField("pointsTo", tr.PointsTo)
	case dnszone.TypeTXT:
		return a.txt(tr.Data)
	}

	data, err := a.substitute(tr.Data)
	if err != nil {
		return "", err
	}

	// The data is RDATA in presentation format. A control character, such
	// as a line break from a parameter, could end the record in a zone file
	// and start another.
	if data == "" || data == "@" || strings.ContainsFunc(data, isControl) {
		return "", fmt.Errorf("%w: %s data %q", ErrInvalidData, tr.Type, data)
	}

	return data, nil
}

// isControl reports whether r is an ASCII control character other than a
// tab, which separates fields like a space.
func isControl(r rune) bool {
	return (r < 0x20 && r != '\t') || r == 0x7f
}

// address returns the address of an A or AAAA record.
func (a *applier) address(tr template.Record) (string, error) {
	v, err := a.target(tr.PointsTo)
	if err != nil {
		return "", err
	}

	addr, err := netip.ParseAddr(v)
	if err != nil || addr.Zone() != "" || addr.Is4() != (tr.Type == dnszone.TypeA) {
		return "", fmt.Errorf("%w: %s pointsTo %q (from %q)", ErrInvalidData, tr.Type, v, tr.PointsTo)
	}

	return addr.String(), nil
}

// targetField resolves and checks a pointsTo or target that holds a name,
// and returns it in canonical form. An SRV target may be "." for no
// service (RFC 2782).
func (a *applier) targetField(field, s string) (string, error) {
	check := targetName
	if field == "target" {
		check = func(t string) bool { return t == "." || targetName(t) }
	}

	if err := checkLiteral(field, s, check); err != nil {
		return "", err
	}

	v, err := a.target(s)
	if err != nil {
		return "", err
	}

	if !check(v) {
		return "", fmt.Errorf("%w: %s %q (from %q)", ErrInvalidData, field, v, s)
	}

	return canonical(v), nil
}

// txt returns the RDATA of a TXT record whose template data is s, TXT-DATA
// in presentation format (draft-05 Section 6.2).
func (a *applier) txt(s string) (string, error) {
	if text, ok, err := literal(s); err != nil {
		return "", err
	} else if _, err := template.ParseTXTData(text); ok && err != nil {
		return "", fmt.Errorf("%w: %w", ErrTemplate, err)
	}

	v, err := a.substitute(s)
	if err != nil {
		return "", err
	}

	text, err := template.ParseTXTData(v)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidData, err)
	}

	return dnszone.FormatTXT(text), nil
}

// srv returns the SRV record of tr, with its variables substituted and its
// values checked.
func (a *applier) srv(tr template.Record) (*record, error) {
	name, err := a.nameField("name", tr.Name, literalName)
	if err != nil {
		return nil, err
	}

	if name != "@" && !dnszone.ValidRecordName(name, dnszone.NameOptions{}) {
		return nil, fmt.Errorf("%w: SRV name %q (from %q)", ErrInvalidData, name, tr.Name)
	}

	protocol, err := a.srvLabel("protocol", tr.Protocol, template.ValidSRVProtocol)
	if err != nil {
		return nil, err
	}

	srvHost := protocol
	if name != "@" {
		srvHost += "." + name
	}

	if !dnszone.ValidRecordName(srvHost, dnszone.NameOptions{}) {
		return nil, fmt.Errorf("%w: SRV host %q", ErrInvalidData, srvHost)
	}

	target, err := a.targetField("target", tr.Target)
	if err != nil {
		return nil, err
	}

	ttl, err := a.ttl(tr.TTL)
	if err != nil {
		return nil, err
	}

	service, err := a.srvLabel("service", tr.Service, template.ValidSRVService)
	if err != nil {
		return nil, err
	}

	numbers := make([]string, 0, 4)
	for _, f := range [...]struct{ name, value string }{
		{"priority", tr.Priority}, {"weight", tr.Weight}, {"port", tr.Port},
	} {
		n, err := a.number(f.name, f.value, maxUint16)
		if err != nil {
			return nil, err
		}

		numbers = append(numbers, strconv.FormatUint(n, 10))
	}

	owner, err := ownerName(service + "." + protocol + "." + a.absolute(name))
	if err != nil {
		return nil, err
	}

	return newRecord(dnszone.Record{
		Name: owner,
		Type: dnszone.TypeSRV,
		TTL:  ttl,
		Data: strings.Join(append(numbers, target), " "),
	}), nil
}

// srvLabel resolves the SRV protocol or service and returns it in lower
// case with one leading "_".
func (a *applier) srvLabel(field, s string, valid func(string) bool) (string, error) {
	text, ok, err := literal(s)
	switch {
	case err != nil:
		return "", err
	case ok && !valid(s):
		return "", fmt.Errorf("%w: SRV %s %q", ErrTemplate, field, s)
	case !ok:
		if text, err = a.substitute(s); err != nil {
			return "", err
		}

		if !valid(text) {
			return "", fmt.Errorf("%w: SRV %s %q (from %q)", ErrInvalidData, field, text, s)
		}
	}

	return "_" + strings.TrimLeft(strings.ToLower(text), "_"), nil
}

// checkLiteral checks a name field written without variables. "" and "@"
// depend on the host and are checked after substitution only.
func checkLiteral(field, s string, valid func(string) bool) error {
	text, ok, err := literal(s)
	if err != nil || !ok || text == "" || text == "@" || valid(text) {
		return err
	}

	return fmt.Errorf("%w: %s %q", ErrTemplate, field, s)
}
