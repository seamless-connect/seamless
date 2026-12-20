package dnsimple

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"go.seamlessconnect.org/seamless/dc/dnszone"
)

// apiRecord is a zone record as the API returns it. Name is relative to the
// zone, "" at the apex. Content is the RDATA without the priority of MX and
// SRV records, with host names that have no trailing dot.
type apiRecord struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Content  string `json:"content"`
	TTL      int64  `json:"ttl"`
	Priority *int64 `json:"priority"`
	Type     string `json:"type"`
}

// errRecord is wrapped by the errors of record.
var errRecord = errors.New("record not valid")

// record returns r as a record of zone, with its RDATA in presentation
// format.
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

	typ, data, err := r.data(r.Name == "")
	if err != nil {
		return dnszone.Record{}, err
	}

	return dnszone.Record{Name: owner, Type: typ, TTL: uint32(r.TTL), Data: data}, nil
}

// data returns the type and RDATA of r. apex tells whether r is at the
// zone apex.
func (r apiRecord) data(apex bool) (dnszone.Type, string, error) {
	typ := dnszone.Type(strings.ToUpper(r.Type))
	if typ == "" {
		return "", "", fmt.Errorf("%w: no type", errRecord)
	}

	switch typ {
	case dnszone.TypeCNAME, dnszone.TypeNS, "PTR":
		data, err := target(r.Content)

		return typ, data, err
	case "ALIAS":
		// An ALIAS at the apex is what Domain Connect calls APEXCNAME.
		if apex {
			typ = dnszone.TypeAPEXCNAME
		}

		data, err := target(r.Content)

		return typ, data, err
	case dnszone.TypeMX:
		data, err := r.prioritized(1)

		return typ, data, err
	case dnszone.TypeSRV:
		data, err := r.prioritized(3)

		return typ, data, err
	case dnszone.TypeTXT, "SPF":
		return typ, txt(r.Content), nil
	case "SOA":
		data, err := soa(r.Content)

		return typ, data, err
	}

	return typ, r.Content, nil
}

// prioritized returns the RDATA of an MX or SRV record: the priority, then
// the content, which is n fields of which the last is a host name.
func (r apiRecord) prioritized(n int) (string, error) {
	if r.Priority == nil || *r.Priority < 0 || *r.Priority > math.MaxUint16 {
		return "", fmt.Errorf("%w: %s record without a valid priority", errRecord, r.Type)
	}

	fields := strings.Fields(r.Content)
	if len(fields) != n {
		return "", fmt.Errorf("%w: %s content %q", errRecord, r.Type, r.Content)
	}

	host, err := target(fields[n-1])
	if err != nil {
		return "", err
	}

	fields[n-1] = host

	return strconv.FormatInt(*r.Priority, 10) + " " + strings.Join(fields, " "), nil
}

// target returns a host name with a trailing dot.
func target(host string) (string, error) {
	if host == "" || strings.ContainsAny(host, " \t") {
		return "", fmt.Errorf("%w: host name %q", errRecord, host)
	}

	return strings.TrimSuffix(host, ".") + ".", nil
}

// txt returns TXT RDATA in presentation format. DNSimple stores what the
// user entered: the bare text, which it quotes when it publishes it, or
// quoted character-strings, which it publishes as they are, split into
// strings of at most 255 octets
// (https://support.dnsimple.com/articles/txt-record-format/). The API
// returns content quoted: one quoted string of any length, or the strings
// the user split it into. Content that starts with a quote and reads as
// quoted strings is taken as quoted; any other content is the text.
func txt(content string) string {
	if !strings.HasPrefix(content, `"`) {
		return dnszone.FormatTXT(content)
	}

	if _, err := dnszone.ParseTXT(content); err == nil {
		return content
	}

	if text, ok := unquote(content); ok {
		return dnszone.FormatTXT(text)
	}

	return dnszone.FormatTXT(content)
}

// unquote returns the text of quoted character-strings of any length,
// joined, and whether content is made of quoted strings only. In a string,
// \DDD is the octet DDD and \X is X.
func unquote(content string) (string, bool) {
	var b strings.Builder

	for i := 0; i < len(content); {
		switch content[i] {
		case ' ', '\t':
			i++
		case '"':
			end, ok := quoted(&b, content, i+1)
			if !ok {
				return "", false
			}

			i = end
		default:
			return "", false
		}
	}

	return b.String(), true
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

// soa returns SOA RDATA with trailing dots on the two names.
func soa(content string) (string, error) {
	fields := strings.Fields(content)
	if len(fields) != 7 {
		return "", fmt.Errorf("%w: SOA content %q", errRecord, content)
	}

	for i := range 2 {
		name, err := target(fields[i])
		if err != nil {
			return "", err
		}

		fields[i] = name
	}

	return strings.Join(fields, " "), nil
}
