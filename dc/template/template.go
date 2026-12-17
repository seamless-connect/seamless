// Package template reads and validates Domain Connect templates
// (draft-ietf-dconn-domainconnect-05 Section 6).
//
// Parse checks a template against the syntax rules of the draft: the
// template properties (Section 6.1), the records and their fields (Section
// 6.2), the variables they use (Section 3, Section 9.1.2) and the "crit"
// must-understand markers (Section 6.1.1, Section 6.2.1). A template that
// passes is returned as a Template, ready to be applied.
//
// Fields that take variables keep them: a Template holds the text as
// written, such as "%ip%" or "www.%sub%". Tokenize splits such text into
// literal text and variables.
package template

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"

	"go.seamlessconnect.org/seamless/dc/dnszone"
)

// ErrInvalid is wrapped by every error about a template that breaks a rule.
var ErrInvalid = errors.New("template: invalid template")

// TypeSPFM is the template type that merges rules into the SPF record at a
// host (draft-05 Section 6.2). The other template-only types, APEXCNAME,
// REDIR301 and REDIR302, are dnszone types: a zone holds them.
const TypeSPFM dnszone.Type = "SPFM"

// Template is a parsed and validated template (draft-05 Section 6.1).
type Template struct {
	ProviderID          string
	ProviderName        string
	ServiceID           string
	ServiceName         string
	Version             int64 // 0 when absent
	LogoURL             string
	Description         string
	VariableDescription string

	SyncBlock          bool
	Shared             bool
	SharedProviderName bool
	SharedServiceName  bool
	SyncPubKeyDomain   string
	SyncRedirectDomain string
	MultiInstance      bool
	WarnPhishing       bool
	HostRequired       bool

	Records []Record

	// Crit lists the properties the template marks as must-understand
	// (draft-05 Section 6.1.1).
	Crit []string
	// Extensions holds the properties this package does not define, such
	// as "vnd.example.flag", as JSON. Those listed in Crit were accepted
	// through Options.Understood: the caller must implement them.
	Extensions map[string]json.RawMessage
}

// Record is one record of a template (draft-05 Section 6.2). Fields hold the
// text as written, variables included; a field the record does not have is
// "". The numeric fields TTL, Priority, Weight and Port hold digits, such as
// "300", or one variable, such as "%ttl%".
type Record struct {
	Type      dnszone.Type
	GroupID   string
	Essential string // "Always", "OnApply" or ""

	Host     string // all types but SRV
	Name     string // SRV
	PointsTo string // A, AAAA, CNAME, NS, MX, APEXCNAME
	Target   string // SRV, REDIR301, REDIR302
	Data     string // TXT and other types
	SPFRules string // SPFM
	Protocol string // SRV
	Service  string // SRV

	TTL      string
	Priority string // MX, SRV
	Weight   string // SRV
	Port     string // SRV

	TXTConflictMatchingMode   string // "None", "All", "Prefix" or ""
	TXTConflictMatchingPrefix string

	// Crit and Extensions are as in Template, for the record's fields
	// (draft-05 Section 6.2.1).
	Crit       []string
	Extensions map[string]json.RawMessage
}

// Options change how Parse checks a template.
type Options struct {
	// Understood lists the extension properties and record fields, such as
	// "vnd.example.foo", that the caller implements. A template or record
	// that lists another unknown name in "crit" and has it is rejected.
	Understood []string
}

// Parse decodes a template from JSON and checks it. Every error wraps
// ErrInvalid, and an *Error says where the template breaks a rule.
func Parse(data []byte, opts Options) (*Template, error) {
	raw, err := decode(data)
	if err != nil {
		return nil, err
	}

	if err := check(raw, opts); err != nil {
		return nil, err
	}

	return build(raw), nil
}

// Error is a rule a template breaks.
type Error struct {
	// Record is the index of the record at fault, or -1 for the template.
	Record int
	// Field is the property or record field at fault, if any.
	Field string
	// Reason says what is wrong.
	Reason string
}

func (e *Error) Error() string {
	where := "template"
	if e.Record >= 0 {
		where = "record " + strconv.Itoa(e.Record)
	}

	if e.Field != "" {
		where += " " + e.Field
	}

	return fmt.Sprintf("template: %s: %s", where, e.Reason)
}

// Unwrap makes errors.Is(err, ErrInvalid) true.
func (e *Error) Unwrap() error { return ErrInvalid }

// object is a decoded JSON object; numbers are json.Number.
type object = map[string]any

// decode reads one JSON object, keeping numbers as written so that 300 and
// 300.0 stay apart.
func decode(data []byte) (object, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()

	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("%w: not JSON: %w", ErrInvalid, err)
	}

	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: data after the template", ErrInvalid)
	}

	obj, ok := v.(object)
	if !ok {
		return nil, &Error{Record: -1, Reason: "not a JSON object"}
	}

	return obj, nil
}

// build converts a checked template.
func build(raw object) *Template {
	t := &Template{
		ProviderID:          str(raw["providerId"]),
		ProviderName:        str(raw["providerName"]),
		ServiceID:           str(raw["serviceId"]),
		ServiceName:         str(raw["serviceName"]),
		LogoURL:             str(raw["logoUrl"]),
		Description:         str(raw["description"]),
		VariableDescription: str(raw["variableDescription"]),
		SyncBlock:           raw["syncBlock"] == true,
		Shared:              raw["shared"] == true,
		SharedProviderName:  raw["sharedProviderName"] == true,
		SharedServiceName:   raw["sharedServiceName"] == true,
		SyncPubKeyDomain:    str(raw["syncPubKeyDomain"]),
		SyncRedirectDomain:  str(raw["syncRedirectDomain"]),
		MultiInstance:       raw["multiInstance"] == true,
		WarnPhishing:        raw["warnPhishing"] == true,
		HostRequired:        raw["hostRequired"] == true,
		Crit:                stringList(raw["crit"]),
		Extensions:          extensions(raw, understoodProperties),
	}

	if v, ok := raw["version"].(json.Number); ok {
		t.Version, _ = v.Int64() // checked: an integer that fits
	}

	records, _ := raw["records"].([]any)
	for _, r := range records {
		t.Records = append(t.Records, buildRecord(r.(object)))
	}

	return t
}

// buildRecord converts a checked record. Fields its type does not define
// are left out (draft-05 Section 6.2.1).
func buildRecord(r object) Record {
	typ := dnszone.Type(str(r["type"]))
	defined := fields(typ)
	get := func(f string) string {
		if !slices.Contains(defined, f) {
			return ""
		}

		return str(r[f])
	}

	return Record{
		Type:                      typ,
		GroupID:                   str(r["groupId"]),
		Essential:                 str(r["essential"]),
		Host:                      get("host"),
		Name:                      get("name"),
		PointsTo:                  get("pointsTo"),
		Target:                    get("target"),
		Data:                      get("data"),
		SPFRules:                  get("spfRules"),
		Protocol:                  get("protocol"),
		Service:                   get("service"),
		TTL:                       get("ttl"),
		Priority:                  get("priority"),
		Weight:                    get("weight"),
		Port:                      get("port"),
		TXTConflictMatchingMode:   get("txtConflictMatchingMode"),
		TXTConflictMatchingPrefix: get("txtConflictMatchingPrefix"),
		Crit:                      stringList(r["crit"]),
		Extensions:                extensions(r, understoodFields),
	}
}

// stringList returns a checked list of strings, such as crit.
func stringList(v any) []string {
	list, _ := v.([]any)

	var out []string
	for _, s := range list {
		out = append(out, s.(string))
	}

	return out
}

// extensions returns the members of an object that are not defined, as
// JSON, or nil when there are none.
func extensions(o object, defined map[string]bool) map[string]json.RawMessage {
	var out map[string]json.RawMessage
	for name, v := range o {
		if defined[name] {
			continue
		}

		data, err := json.Marshal(v)
		if err != nil {
			continue // cannot happen: v was decoded from JSON
		}

		if out == nil {
			out = make(map[string]json.RawMessage)
		}

		out[name] = data
	}

	return out
}

// str returns a string or number value as text, and "" for anything else.
func str(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	default:
		return ""
	}
}
