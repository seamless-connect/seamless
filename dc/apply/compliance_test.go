package apply_test

import (
	"context"
	"testing"

	"go.seamlessconnect.org/seamless/dc/apply"
	"go.seamlessconnect.org/seamless/dc/dnszone"
	"go.seamlessconnect.org/seamless/dc/template"
	"go.seamlessconnect.org/seamless/internal/compliance"
)

// unsupported are the suite tags of features this package does not
// implement yet.
var unsupported = []string{"spfm", "redirect", "signature"}

func TestCompliance(t *testing.T) {
	compliance.RunApply(t, compliance.Options{SkipTags: unsupported}, func() compliance.ApplyFunc {
		return applyCase
	})
}

func applyCase(_ context.Context, in compliance.ApplyInput) ([]dnszone.Record, error) {
	tmpl, err := template.Parse(in.Template, template.Options{})
	if err != nil {
		return nil, err
	}

	res, err := apply.Template(tmpl, in.Zone, apply.Request{
		Domain:   in.Domain,
		Host:     in.Host,
		Params:   in.Params,
		GroupIDs: in.GroupIDs,
		Async:    in.Mode == "async",
	})
	if err != nil {
		return nil, err
	}

	return res.Zone, nil
}
