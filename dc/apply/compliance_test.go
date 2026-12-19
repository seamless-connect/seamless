package apply_test

import (
	"context"
	"testing"

	"go.seamlessconnect.org/seamless/dc/apply"
	"go.seamlessconnect.org/seamless/dc/dnszone"
	"go.seamlessconnect.org/seamless/dc/template"
	"go.seamlessconnect.org/seamless/internal/compliance"
)

// options select the compliance cases this package runs: those of a
// provider that keeps no record of which template wrote which record.
var options = compliance.Options{
	Skip: map[string]string{
		// template.Parse rejects a template whose syncPubKeyDomain is not
		// a dc-pubkey-domain, as the validate_template cases require, so
		// such a template is never applied, signed or not.
		"d05_at_pubkey_domain_invalid_async_no_sig": "the template is invalid: syncPubKeyDomain keys..example.net",
	},
}

func TestCompliance(t *testing.T) {
	compliance.RunApply(t, options, func() compliance.ApplyFunc { return applyCase })
}

func TestComplianceSequence(t *testing.T) {
	compliance.RunApplySequence(t, options, func() compliance.ApplyFunc { return applyCase })
}

// applyCase applies a case with a provider that serves redirects without
// records of its own, so the zones are compared as the suite gives them.
func applyCase(ctx context.Context, in compliance.ApplyInput) ([]dnszone.Record, error) {
	tmpl, err := template.Parse(in.Template, template.Options{})
	if err != nil {
		return nil, err
	}

	res, err := apply.Template(ctx, tmpl, in.Zone, apply.Request{
		Domain:   in.Domain,
		Host:     in.Host,
		Params:   in.Params,
		GroupIDs: in.GroupIDs,
		Async:    in.Mode == "async",
		Query:    in.QueryString,
		Resolver: in.DNS,
		Redirect: &apply.Redirect{},
	})
	if err != nil {
		return nil, err
	}

	return res.Zone, nil
}
