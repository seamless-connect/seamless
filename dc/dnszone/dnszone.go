// Package dnszone holds the DNS record model that Domain Connect templates
// are applied to.
//
// A [Record] keeps its RDATA in presentation (master file) format, as in
// RFC 1035 Section 5.1 and the Domain Connect compliance suite: an MX record
// is "10 mx.example.net.", a TXT record is quoted character-strings. The
// model is the same for every record type, including types this package does
// not know, and for the pseudo-types of features that are not plain DNS
// ([TypeAPEXCNAME], [TypeREDIR301], [TypeREDIR302]).
package dnszone

import (
	"errors"
	"strconv"
	"strings"
)

// Errors returned by this package. They are wrapped with detail; test for
// them with errors.Is.
var (
	// ErrMalformedTXT is returned for TXT RDATA that is not valid
	// presentation format.
	ErrMalformedTXT = errors.New("dnszone: malformed TXT data")
	// ErrInvalidName is returned for a name that has no IDNA A-label form.
	ErrInvalidName = errors.New("dnszone: invalid name")
)

// Type is a resource record type mnemonic in upper case, such as "A" or
// "TXT", or a pseudo-type. Types without a mnemonic use the RFC 3597 form
// "TYPE256".
type Type string

// Record types that Domain Connect templates write.
const (
	TypeA     Type = "A"
	TypeAAAA  Type = "AAAA"
	TypeCAA   Type = "CAA"
	TypeCNAME Type = "CNAME"
	TypeMX    Type = "MX"
	TypeNS    Type = "NS"
	TypeSRV   Type = "SRV"
	TypeTXT   Type = "TXT"
)

// Pseudo-types for features that are not plain DNS records.
const (
	// TypeAPEXCNAME is a CNAME at the zone apex, flattened by the DNS
	// provider. Its data is the target name.
	TypeAPEXCNAME Type = "APEXCNAME"

	// TypeREDIR301 and TypeREDIR302 are HTTP redirects served by the DNS
	// provider. Their data is the target URL and they have no TTL.
	TypeREDIR301 Type = "REDIR301"
	TypeREDIR302 Type = "REDIR302"
)

// Pseudo reports whether t is one of the pseudo-types.
func (t Type) Pseudo() bool {
	switch t {
	case TypeAPEXCNAME, TypeREDIR301, TypeREDIR302:
		return true
	}

	return false
}

// Redirect reports whether t is an HTTP redirect pseudo-type, which has no
// TTL.
func (t Type) Redirect() bool {
	return t == TypeREDIR301 || t == TypeREDIR302
}

// Record is one resource record of a zone.
type Record struct {
	// Name is the owner name, fully qualified with a trailing dot
	// ("www.example.com."). An SRV owner includes service and protocol
	// ("_sip._tcp.example.com.").
	Name string

	// Type is the record type.
	Type Type

	// TTL is the time to live in seconds. Redirect pseudo-records have none
	// and leave it zero.
	TTL uint32

	// Data is the RDATA in presentation format. See FormatTXT and ParseTXT
	// for TXT records.
	Data string
}

// String returns the record in master file form, as in
// "www.example.com. 300 A 192.0.2.1".
func (r Record) String() string {
	var b strings.Builder
	b.WriteString(r.Name)
	b.WriteByte(' ')

	if !r.Type.Redirect() {
		b.WriteString(strconv.FormatUint(uint64(r.TTL), 10))
		b.WriteByte(' ')
	}

	b.WriteString(string(r.Type))
	b.WriteByte(' ')
	b.WriteString(r.Data)

	return b.String()
}
