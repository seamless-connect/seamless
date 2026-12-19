package template_test

import (
	"errors"
	"testing"

	"go.seamlessconnect.org/seamless/dc/template"
	"go.seamlessconnect.org/seamless/internal/compliance"
)

func TestComplianceValidateTemplate(t *testing.T) {
	t.Parallel()

	for _, c := range compliance.Cases[compliance.ValidateTemplateCase](t, compliance.ValidateTemplate) {
		t.Run(c.ID, func(t *testing.T) {
			t.Parallel()

			data, err := compliance.NodeJSON(&c.Input.Template)
			if err != nil {
				t.Fatal(err)
			}

			_, err = template.Parse(data, template.Options{})
			switch {
			case c.Expect.Valid && err != nil:
				t.Errorf("%s: rejected: %v\n%s", c.Description, err, data)
			case !c.Expect.Valid && err == nil:
				t.Errorf("%s: accepted\n%s", c.Description, data)
			case err != nil && !errors.Is(err, template.ErrInvalid):
				t.Errorf("error does not wrap ErrInvalid: %v", err)
			}
		})
	}
}
