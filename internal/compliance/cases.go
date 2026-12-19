package compliance

import (
	"context"
	"net"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Meta holds the keys every case may carry.
type Meta struct {
	ID          string   `yaml:"id"`
	Description string   `yaml:"description"`
	Kind        string   `yaml:"kind"`
	Tags        []string `yaml:"tags"`
}

// ValidateTemplateCase is a validate_template case: a template that must be
// accepted or rejected.
type ValidateTemplateCase struct {
	Meta  `yaml:",inline"`
	Input struct {
		// Template is the template; NodeJSON gives it as JSON.
		Template yaml.Node `yaml:"template"`
	} `yaml:"input"`
	Expect struct {
		// Valid says whether the template must be accepted.
		Valid bool `yaml:"valid"`
	} `yaml:"expect"`
}

// PublicKeyCase is a public_key case: assemble the key material from the TXT
// records at a key name.
type PublicKeyCase struct {
	Meta  `yaml:",inline"`
	Input struct {
		// TXTRecords lists the TXT records at the key name, each a list of
		// character-strings.
		TXTRecords [][]string `yaml:"txt_records"`
	} `yaml:"input"`
	Expect struct {
		// Key is the assembled key material (base64 without PEM armour), or
		// nil when the records give no usable key.
		Key *string `yaml:"key"`
	} `yaml:"expect"`
}

// VerifySignatureCase is a verify_signature case: check the signature of a
// query string of the synchronous flow.
type VerifySignatureCase struct {
	Meta  `yaml:",inline"`
	Input struct {
		SyncPubKeyDomain string `yaml:"sync_pub_key_domain"`
		DNS              DNS    `yaml:"dns"`
		QueryString      string `yaml:"query_string"`
	} `yaml:"input"`
	Expect struct {
		Valid bool `yaml:"valid"`
	} `yaml:"expect"`
}

// DNS answers TXT lookups from a case: owner name to TXT records, each a list
// of character-strings. Names that are not listed do not exist.
type DNS map[string][][]string

// LookupTXT has the signature of [net.Resolver.LookupTXT]: the
// character-strings of each record are concatenated. A name that is not
// listed gives a not-found [net.DNSError].
func (d DNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	want := strings.TrimSuffix(name, ".")
	for owner, records := range d {
		if !strings.EqualFold(strings.TrimSuffix(owner, "."), want) {
			continue
		}

		txt := make([]string, len(records))
		for i, strs := range records {
			txt[i] = strings.Join(strs, "")
		}

		return txt, nil
	}

	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}
