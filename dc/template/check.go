package template

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"go.seamlessconnect.org/seamless/dc/dnszone"
	"go.seamlessconnect.org/seamless/dc/spf"
)

// check applies every rule of draft-05 to a decoded template.
func check(t object, opts Options) error {
	if err := checkProperties(t); err != nil {
		return err
	}

	if err := checkCrit(t, -1, understoodProperties, opts.Understood); err != nil {
		return err
	}

	for i, r := range t["records"].([]any) {
		rec, ok := r.(object)
		if !ok {
			return &Error{Record: i, Reason: "not a JSON object"}
		}

		if err := checkRecord(i, rec, opts); err != nil {
			return err
		}
	}

	return nil
}

// Template properties (draft-05 Section 6.1).
var (
	requiredProperties = []string{"providerId", "providerName", "serviceId", "serviceName", "records"}
	booleanProperties  = []string{
		"syncBlock", "shared", "sharedProviderName", "sharedServiceName",
		"multiInstance", "warnPhishing", "hostRequired",
	}

	understoodProperties = set(
		"providerId", "providerName", "serviceId", "serviceName", "version",
		"templateSpecVersion", "logoUrl", "description", "variableDescription",
		"syncBlock", "shared", "sharedProviderName", "sharedServiceName",
		"syncPubKeyDomain", "syncRedirectDomain", "multiInstance",
		"warnPhishing", "hostRequired", "crit", "records",
	)
)

// supportedSpecVersions are the templateSpecVersion values this package
// implements (draft-05 Section 6.1.1).
var supportedSpecVersions = []int64{1}

func checkProperties(t object) error {
	fail := func(field, format string, args ...any) error {
		return &Error{Record: -1, Field: field, Reason: fmt.Sprintf(format, args...)}
	}

	for name := range t {
		if !validPropertyName(name) {
			return fail(name, "not a dc-template-property name")
		}
	}

	for _, name := range requiredProperties {
		if _, ok := t[name]; !ok {
			return fail(name, "required property missing")
		}
	}

	for _, name := range []string{"providerId", "serviceId"} {
		if !validID(t[name]) {
			return fail(name, "%s is not a dc-id", show(t[name]))
		}
	}

	for _, name := range []string{"providerName", "serviceName"} {
		if !assignableText(t[name], 1, 255) {
			return fail(name, "not a dc-display-name of 1 to 255 characters")
		}
	}

	for _, name := range []string{"description", "variableDescription"} {
		if v, ok := t[name]; ok && !assignableText(v, 0, 2048) {
			return fail(name, "not a dc-description-text of at most 2048 characters")
		}
	}

	if v, ok := t["version"]; ok {
		if n, isInt := integer(v); !isInt || n < 1 {
			return fail("version", "%s is not an integer of 1 or more", show(v))
		}

		// The draft sets no maximum; Template.Version is an int64.
		if _, err := v.(json.Number).Int64(); err != nil {
			return fail("version", "%s is larger than this package supports", show(v))
		}
	}

	if v, ok := t["templateSpecVersion"]; ok {
		if n, isInt := integer(v); !isInt || !slices.Contains(supportedSpecVersions, n) {
			return fail("templateSpecVersion", "%s is not supported; supported: 1", show(v))
		}
	}

	if v, ok := t["logoUrl"]; ok && !httpsURL(v) {
		return fail("logoUrl", "%s is not an https URI", show(v))
	}

	for _, name := range booleanProperties {
		if v, ok := t[name]; ok {
			if _, isBool := v.(bool); !isBool {
				return fail(name, "%s is not true or false", show(v))
			}
		}
	}

	if v, ok := t["syncPubKeyDomain"]; ok && !validPubKeyDomain(v) {
		return fail("syncPubKeyDomain", "%s is not a dc-pubkey-domain", show(v))
	}

	if v, ok := t["syncRedirectDomain"]; ok && !validHostList(v) {
		return fail("syncRedirectDomain", "%s is not a dc-host-list", show(v))
	}

	if err := checkCritSyntax(t, -1); err != nil {
		return err
	}

	if _, ok := t["records"].([]any); !ok {
		return fail("records", "not a list")
	}

	return nil
}

// checkCritSyntax checks that "crit", if present, is a non-empty list of
// property or field names (draft-05 Section 6.1, Section 6.2).
func checkCritSyntax(element object, record int) error {
	v, ok := element["crit"]
	if !ok {
		return nil
	}

	names, ok := v.([]any)
	if !ok || len(names) == 0 {
		return &Error{Record: record, Field: "crit", Reason: "not a non-empty list"}
	}

	for _, n := range names {
		if !validPropertyName(n) {
			return &Error{Record: record, Field: "crit", Reason: show(n) + " is not a property name"}
		}
	}

	return nil
}

// checkCrit rejects an element that lists a name in "crit", has it, and
// does not understand it (draft-05 Section 6.1.1, Section 6.2.1). A name
// listed but absent is understood.
func checkCrit(element object, record int, understood map[string]bool, extensions []string) error {
	v, ok := element["crit"]
	if !ok {
		return nil
	}

	names, ok := v.([]any)
	if !ok {
		return &Error{Record: record, Field: "crit", Reason: "not a list of names"}
	}

	for _, n := range names {
		name, ok := n.(string)
		if !ok {
			return &Error{Record: record, Field: "crit", Reason: "not a list of names"}
		}

		if _, present := element[name]; present && !understood[name] && !slices.Contains(extensions, name) {
			return &Error{Record: record, Field: "crit", Reason: fmt.Sprintf("%q is not understood", name)}
		}
	}

	return nil
}

// Record fields (draft-05 Section 6.2, Table 1). APEXCNAME, REDIR301 and
// REDIR302 are extensions; other types use genericFields.
var (
	definedFields = map[dnszone.Type][]string{
		dnszone.TypeA:         {"host", "pointsTo", "ttl"},
		dnszone.TypeAAAA:      {"host", "pointsTo", "ttl"},
		dnszone.TypeCNAME:     {"host", "pointsTo", "ttl"},
		dnszone.TypeNS:        {"host", "pointsTo", "ttl"},
		dnszone.TypeMX:        {"host", "pointsTo", "ttl", "priority"},
		dnszone.TypeTXT:       {"host", "data", "ttl", "txtConflictMatchingMode", "txtConflictMatchingPrefix"},
		dnszone.TypeSRV:       {"name", "target", "ttl", "priority", "protocol", "service", "weight", "port"},
		TypeSPFM:              {"host", "spfRules", "ttl"},
		dnszone.TypeAPEXCNAME: {"host", "pointsTo", "ttl"},
		dnszone.TypeREDIR301:  {"host", "target"},
		dnszone.TypeREDIR302:  {"host", "target"},
	}

	genericFields  = []string{"host", "data", "ttl"}
	requiredFields = map[dnszone.Type][]string{
		dnszone.TypeTXT:       {"host", "data", "ttl"},
		TypeSPFM:              {"host", "spfRules"},
		dnszone.TypeAPEXCNAME: {"pointsTo", "ttl"},
	}

	stringFields = set(
		"host", "name", "pointsTo", "target", "data", "spfRules", "protocol",
		"service", "txtConflictMatchingMode", "txtConflictMatchingPrefix",
	)
	substitutedFields = set(
		"host", "name", "pointsTo", "target", "data", "spfRules", "protocol",
		"service", "ttl", "priority", "weight", "port",
	)
	numericMax = map[string]int64{"ttl": -1, "priority": 65535, "weight": 65535, "port": 65535}

	understoodFields = set(
		"type", "groupId", "essential", "host", "name", "pointsTo", "ttl",
		"data", "txtConflictMatchingMode", "txtConflictMatchingPrefix",
		"priority", "weight", "port", "protocol", "service", "target",
		"spfRules", "crit",
	)
)

// fields returns the fields defined for a record type.
func fields(typ dnszone.Type) []string {
	if f, ok := definedFields[typ]; ok {
		return f
	}

	return genericFields
}

// recordCheck checks one record. Its methods return the first rule broken.
type recordCheck struct {
	index int
	rec   object
	typ   dnszone.Type
}

func (c recordCheck) fail(field, format string, args ...any) error {
	return &Error{Record: c.index, Field: field, Reason: fmt.Sprintf(format, args...)}
}

func checkRecord(index int, rec object, opts Options) error {
	if err := checkCrit(rec, index, understoodFields, opts.Understood); err != nil {
		return err
	}

	c := recordCheck{index: index, rec: rec}

	for name := range rec {
		if !validPropertyName(name) {
			return c.fail(name, "not a dc-record-field name")
		}
	}

	if err := c.checkCommon(); err != nil {
		return err
	}

	present := c.present()
	for _, step := range []func([]string) error{
		c.checkTypes, c.checkTXTConflict, c.checkVariables, c.checkAt,
		c.checkLiteralNames, c.checkLiteralValues, c.checkNeverSubstituted,
	} {
		if err := step(present); err != nil {
			return err
		}
	}

	return nil
}

// checkCommon checks the fields every record has: type, groupId, essential
// and crit, and that the required fields of the type are there.
func (c *recordCheck) checkCommon() error {
	typ, ok := c.rec["type"]
	if !ok {
		return c.fail("type", "required field missing")
	}

	if !validRecordType(typ) {
		return c.fail("type", "%s is not a dc-record-type", show(typ))
	}

	c.typ = dnszone.Type(typ.(string))

	if v, ok := c.rec["groupId"]; ok && !validID(v) {
		return c.fail("groupId", "%s is not a dc-id", show(v))
	}

	if v, ok := c.rec["essential"]; ok && v != "Always" && v != "OnApply" {
		return c.fail("essential", "%s is not Always or OnApply", show(v))
	}

	if err := checkCritSyntax(c.rec, c.index); err != nil {
		return err
	}

	required, ok := requiredFields[c.typ]
	if !ok {
		required = fields(c.typ)
	}

	for _, f := range required {
		if _, ok := c.rec[f]; !ok {
			return c.fail(f, "required field missing")
		}
	}

	return nil
}

// present returns the fields of the record's type that it has. Other
// fields are ignored (draft-05 Section 6.2.1).
func (c recordCheck) present() []string {
	var out []string
	for _, f := range fields(c.typ) {
		if _, ok := c.rec[f]; ok {
			out = append(out, f)
		}
	}

	return out
}

// checkTypes checks that string fields are strings and numeric fields are
// numbers or one variable (draft-05 Section 3, dc-ttl-tmpl and
// dc-uint16-tmpl).
func (c recordCheck) checkTypes(present []string) error {
	for _, f := range present {
		v := c.rec[f]
		if _, isString := v.(string); stringFields[f] && !isString {
			return c.fail(f, "%s is not a string", show(v))
		}

		if limit, ok := numericMax[f]; ok {
			valid, err := numericField(v, limit)
			if err != nil {
				return c.fail(f, "%v", err)
			}

			if !valid {
				return c.fail(f, "%s is not a valid number or a single %%variable%%", show(v))
			}
		}
	}

	return nil
}

// checkTXTConflict checks txtConflictMatchingMode and, with mode Prefix,
// txtConflictMatchingPrefix (draft-05 Section 6.2).
func (c recordCheck) checkTXTConflict(present []string) error {
	if !slices.Contains(present, "txtConflictMatchingMode") {
		return nil
	}

	mode := c.rec["txtConflictMatchingMode"]
	if mode != "None" && mode != "All" && mode != "Prefix" {
		return c.fail("txtConflictMatchingMode", "%s is not None, All or Prefix", show(mode))
	}

	if mode != "Prefix" {
		return nil // the prefix means nothing then, and is ignored
	}

	prefix, ok := c.rec["txtConflictMatchingPrefix"]
	if !ok {
		return c.fail("txtConflictMatchingPrefix", "required with mode Prefix")
	}

	if s, isString := prefix.(string); !isString || !printableASCII(s) {
		return c.fail("txtConflictMatchingPrefix", "%s is not non-empty printable ASCII", show(prefix))
	}

	return nil
}

// checkVariables checks the variable syntax of every substituted field and
// that no variable is named like an apply parameter (draft-05 Section
// 9.1.2).
func (c recordCheck) checkVariables(present []string) error {
	for _, f := range present {
		s, ok := c.rec[f].(string)
		if !ok || !substitutedFields[f] {
			continue
		}

		names, err := Variables(s)
		if err != nil {
			return c.fail(f, "%v", err)
		}

		for _, name := range names {
			if reservedVariable(name) {
				return c.fail(f, "variable %%%s%% is named like an apply parameter", name)
			}
		}
	}

	return nil
}

// checkAt checks that "@" stands alone in a name field, and is not the
// pointsTo of A, AAAA or NS (draft-05 Section 6.2, Section 9.1.2).
func (c recordCheck) checkAt(present []string) error {
	for _, f := range []string{"host", "name", "pointsTo", "target"} {
		if !slices.Contains(present, f) || f == "target" && c.typ.Redirect() {
			continue
		}

		s := c.rec[f].(string)
		if s == "@" {
			continue
		}

		tokens, _ := Tokenize(s) // checked by checkVariables
		for _, t := range tokens {
			if !t.Variable && strings.Contains(t.Text, "@") {
				return c.fail(f, `"@" must stand alone: %q`, s)
			}
		}
	}

	if c.rec["pointsTo"] == "@" && (c.typ == dnszone.TypeA || c.typ == dnszone.TypeAAAA || c.typ == dnszone.TypeNS) {
		return c.fail("pointsTo", `"@" is not allowed for %s`, c.typ)
	}

	return nil
}

// literal returns the text of a field without variables. ok is false when
// the record has no such field or it holds a variable.
func (c recordCheck) literal(present []string, f string) (string, bool) {
	if !slices.Contains(present, f) {
		return "", false
	}

	s, isString := c.rec[f].(string)
	if !isString {
		return "", false
	}

	text, ok, _ := literalText(s) // syntax checked by checkVariables

	return text, ok
}

// checkLiteralNames checks names written without variables: the host,
// pointsTo of CNAME, MX, NS and APEXCNAME, and the SRV name and target.
func (c recordCheck) checkLiteralNames(present []string) error {
	host := dnszone.NameOptions{Wildcard: true, TrailingDot: true}
	name := dnszone.NameOptions{TrailingDot: true}

	type nameRule struct {
		field     string
		opts      dnszone.NameOptions
		allowRoot bool // the SRV target "." means "no service"
	}

	var rules []nameRule

	switch c.typ {
	case dnszone.TypeSRV:
		rules = append(rules, nameRule{"name", name, false}, nameRule{"target", name, true})
	case dnszone.TypeAPEXCNAME:
	default:
		rules = append(rules, nameRule{"host", host, false})
	}

	switch c.typ {
	case dnszone.TypeCNAME, dnszone.TypeMX, dnszone.TypeNS, dnszone.TypeAPEXCNAME:
		rules = append(rules, nameRule{"pointsTo", name, false})
	}

	for _, r := range rules {
		text, ok := c.literal(present, r.field)
		if !ok || text == "" || text == "@" || r.allowRoot && text == "." {
			continue
		}

		if !dnszone.ValidRecordName(text, r.opts) {
			return c.fail(r.field, "%q is not a valid name", text)
		}
	}

	return nil
}

// checkLiteralValues checks values written without variables: A and AAAA
// addresses, SRV protocol and service, TXT data and SPF rules.
func (c recordCheck) checkLiteralValues(present []string) error {
	switch c.typ {
	case dnszone.TypeA, dnszone.TypeAAAA:
		if text, ok := c.literal(present, "pointsTo"); ok && !validAddress(text, c.typ == dnszone.TypeA) {
			return c.fail("pointsTo", "%q is not an %s address", text, map[bool]string{true: "IPv4", false: "IPv6"}[c.typ == dnszone.TypeA])
		}
	case dnszone.TypeSRV:
		if text, ok := c.literal(present, "protocol"); ok && !ValidSRVProtocol(text) {
			return c.fail("protocol", "%q is not _tcp, _udp, _sctp or _dccp", text)
		}

		if text, ok := c.literal(present, "service"); ok && !ValidSRVService(text) {
			return c.fail("service", "%q is not a dc-srv-service", text)
		}
	case dnszone.TypeTXT:
		if text, ok := c.literal(present, "data"); ok {
			if _, err := ParseTXTData(text); err != nil {
				return c.fail("data", "%v", err)
			}
		}
	case TypeSPFM:
		if text, ok := c.literal(present, "spfRules"); ok {
			if _, err := spf.ParseRules(text); err != nil {
				return c.fail("spfRules", "%v", err)
			}
		}
	}

	return nil
}

// checkNeverSubstituted checks fields that take no variables, on every
// record whatever its type: no "%" in type, groupId, essential and
// txtConflictMatchingMode, and in ttl, priority, weight and port either no
// "%" or exactly one variable.
func (c recordCheck) checkNeverSubstituted([]string) error {
	for _, f := range []string{"groupId", "type", "essential", "txtConflictMatchingMode"} {
		if v, ok := c.rec[f]; ok && strings.Contains(fmt.Sprint(v), "%") {
			return c.fail(f, "takes no variable: %s", show(v))
		}
	}

	for _, f := range []string{"ttl", "priority", "weight", "port"} {
		s, ok := c.rec[f].(string)
		if !ok || !strings.Contains(s, "%") {
			continue
		}

		tokens, err := Tokenize(s)
		if err != nil {
			return c.fail(f, "%v", err)
		}

		if len(tokens) != 1 || !tokens[0].Variable {
			return c.fail(f, "takes a number or one variable: %q", s)
		}
	}

	return nil
}

// numericField checks a ttl, priority, weight or port value: a JSON
// integer, a string of digits without a leading zero, or a string that is
// exactly one variable. limit < 0 means no upper limit.
func numericField(v any, limit int64) (bool, error) {
	if n, ok := integer(v); ok {
		return n >= 0 && (limit < 0 || n <= limit), nil
	}

	s, ok := v.(string)
	if !ok {
		return false, nil
	}

	tokens, err := Tokenize(s)
	if err != nil {
		return false, err
	}

	if slices.ContainsFunc(tokens, func(t Token) bool { return t.Variable }) {
		return len(tokens) == 1, nil
	}

	n, ok := plainNumber(s)

	return ok && (limit < 0 || n <= limit), nil
}

// integer returns v as an integer if it is a JSON number written as one,
// such as 300, not 300.0 or 3e2.
func integer(v any) (int64, bool) {
	num, ok := v.(json.Number)
	if !ok || strings.ContainsAny(num.String(), ".eE") {
		return 0, false
	}

	n, err := num.Int64()
	if err != nil {
		// Too large for int64, but an integer: larger than any limit.
		return 1<<63 - 1, !strings.HasPrefix(num.String(), "-")
	}

	return n, true
}

// plainNumber parses ASCII digits without a leading zero ("0" is valid).
func plainNumber(s string) (int64, bool) {
	if s == "" || len(s) > 1 && s[0] == '0' || !asciiDigits(s) {
		return 0, false
	}

	var n int64
	for i := range len(s) {
		if n > (1<<62)/10 {
			return 1<<63 - 1, true // larger than any limit
		}

		n = n*10 + int64(s[i]-'0')
	}

	return n, true
}

func validAddress(s string, v4 bool) bool {
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Zone() != "" {
		return false
	}

	if v4 {
		return ip.Is4()
	}

	return ip.Is6()
}

func set(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}

	return m
}

// show formats a JSON value for an error message.
func show(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}

	return string(b)
}
