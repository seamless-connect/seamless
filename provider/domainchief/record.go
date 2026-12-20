package domainchief

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"go.seamlessconnect.org/seamless/dc/dnszone"
)

// apiRecord is a record as the API returns it. Name is relative to the
// zone, "" at the apex. Content is the RDATA without the priority of MX and
// SRV records, which is Prio, and with host names that have no trailing
// dot, except the target of an SRV record, which is kept as entered.
type apiRecord struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int64  `json:"ttl"`
	Prio    int64  `json:"prio"`
}

// errRecord is wrapped by the errors of record.
var errRecord = errors.New("record not valid")

// errSkip is returned by data for a record that is not part of the zone a
// template sees.
var errSkip = errors.New("record skipped")

// record returns r as a record of zone, with its RDATA in presentation
// format. It returns errSkip for an SOA record: Domain Chief manages it,
// and templates never touch it.
func (r apiRecord) record(zone string) (dnszone.Record, error) {
	owner := zone + "."
	if r.Name != "" {
		owner = r.Name + "." + owner
	}

	owner, err := dnszone.CanonicalName(owner)
	if err != nil {
		return dnszone.Record{}, fmt.Errorf("%w: %w", errRecord, err)
	}

	if r.TTL < 0 || r.TTL > math.MaxUint32 {
		return dnszone.Record{}, fmt.Errorf("%w: TTL %d", errRecord, r.TTL)
	}

	typ, data, err := r.data(zone)
	if err != nil {
		return dnszone.Record{}, err
	}

	return dnszone.Record{Name: owner, Type: typ, TTL: uint32(r.TTL), Data: data}, nil
}

// data returns the type and RDATA of r, a record of zone.
func (r apiRecord) data(zone string) (dnszone.Type, string, error) {
	typ := dnszone.Type(strings.ToUpper(r.Type))

	switch typ {
	case "":
		return "", "", fmt.Errorf("%w: no type", errRecord)
	case "SOA":
		return "", "", errSkip
	case dnszone.TypeCNAME, dnszone.TypeNS, "PTR":
		data, err := target(r.Content)

		return typ, data, err
	case "ALIAS":
		// An ALIAS at the apex is what Domain Connect calls APEXCNAME.
		if r.Name == "" {
			typ = dnszone.TypeAPEXCNAME
		}

		data, err := target(r.Content)

		return typ, data, err
	case dnszone.TypeMX:
		data, err := r.mx()

		return typ, data, err
	case dnszone.TypeSRV:
		data, err := r.srv(zone)

		return typ, data, err
	case dnszone.TypeTXT:
		return typ, txt(r.Content), nil
	}

	return typ, r.Content, nil
}

// mx returns the RDATA of an MX record. A null MX (RFC 7505) has the
// content ".".
func (r apiRecord) mx() (string, error) {
	prio, err := r.priority()
	if err != nil {
		return "", err
	}

	if r.Content == "." {
		return prio + " .", nil
	}

	host, err := target(r.Content)
	if err != nil {
		return "", err
	}

	return prio + " " + host, nil
}

// srv returns the RDATA of an SRV record of zone. Its content is "weight
// port target", as entered: a target with a trailing dot is absolute, "."
// is no service, and any other target is relative to zone.
func (r apiRecord) srv(zone string) (string, error) {
	prio, err := r.priority()
	if err != nil {
		return "", err
	}

	fields := strings.Fields(r.Content)
	if len(fields) != 3 {
		return "", fmt.Errorf("%w: SRV content %q", errRecord, r.Content)
	}

	if !strings.HasSuffix(fields[2], ".") {
		fields[2] += "." + zone + "."
	}

	return prio + " " + strings.Join(fields, " "), nil
}

// priority returns the priority of an MX or SRV record.
func (r apiRecord) priority() (string, error) {
	if r.Prio < 0 || r.Prio > math.MaxUint16 {
		return "", fmt.Errorf("%w: %s priority %d", errRecord, r.Type, r.Prio)
	}

	return strconv.FormatInt(r.Prio, 10), nil
}

// target returns a host name with a trailing dot.
func target(host string) (string, error) {
	if host == "" || host == "." || strings.ContainsAny(host, " \t") {
		return "", fmt.Errorf("%w: host name %q", errRecord, host)
	}

	return strings.TrimSuffix(host, ".") + ".", nil
}

// txt returns TXT RDATA in presentation format. The API returns content in
// quoted character-strings, such as "v=spf1 -all", with \DDD and \X escapes:
// a quote in the text may come back as \034. Each string is quoted again
// with the escapes Seamless writes, so equal text gives equal RDATA. A
// string over 255 octets, which Domain Chief splits when it publishes it,
// is split here too, and the strings after it keep their own boundaries.
// Content that is not quoted strings is the text.
func txt(content string) string {
	strs, ok := quotedStrings(content)
	if !ok {
		return dnszone.FormatTXT(content)
	}

	quoted := make([]string, len(strs))
	for i, s := range strs {
		quoted[i] = dnszone.FormatTXT(s)
	}

	return strings.Join(quoted, " ")
}

// quotedStrings returns the quoted character-strings of content, of any
// length, and whether content is made of one or more quoted strings only.
// In a string, \DDD is the octet DDD and \X is X.
func quotedStrings(content string) ([]string, bool) {
	var strs []string

	for i := 0; i < len(content); {
		switch content[i] {
		case ' ', '\t':
			i++
		case '"':
			var b strings.Builder

			end, ok := quoted(&b, content, i+1)
			if !ok {
				return nil, false
			}

			strs = append(strs, b.String())
			i = end
		default:
			return nil, false
		}
	}

	return strs, strs != nil
}

// quoted writes the text of the quoted string that starts at content[i],
// after its opening quote, to b. It returns the index after the closing
// quote, and whether the string is closed.
func quoted(b *strings.Builder, content string, i int) (int, bool) {
	for i < len(content) {
		c := content[i]

		switch {
		case c == '"':
			return i + 1, true
		case c != '\\':
			b.WriteByte(c)
			i++
		case i+3 < len(content) && digits(content[i+1:i+4]):
			n, err := strconv.ParseUint(content[i+1:i+4], 10, 8)
			if err != nil {
				return 0, false
			}

			b.WriteByte(byte(n))
			i += 4
		case i+1 < len(content):
			b.WriteByte(content[i+1])
			i += 2
		default:
			return 0, false
		}
	}

	return 0, false
}

// digits reports whether s is made of ASCII digits only.
func digits(s string) bool {
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return false
		}
	}

	return true
}
