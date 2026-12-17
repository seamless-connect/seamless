package compliance

import (
	"path"
	"testing"
)

// TestSuiteWellFormed checks the vendored suite itself, so a bad sync fails
// here rather than as confusing failures in the packages that use it.
func TestSuiteWellFormed(t *testing.T) {
	t.Parallel()

	files, err := Files()
	if err != nil {
		t.Fatal(err)
	}

	if len(files) == 0 {
		t.Fatal("no suite files found")
	}

	folders := map[SuiteType]bool{
		Apply: true, ApplySequence: true, ValidateTemplate: true,
		VerifySignature: true, PublicKey: true,
	}

	ids := map[string]string{}
	for _, f := range files {
		if f.Version != Version {
			t.Errorf("%s: version %q, want %q", f.Path, f.Version, Version)
		}

		if !folders[f.SuiteType] {
			t.Errorf("%s: unknown suite_type %q", f.Path, f.SuiteType)
		}

		if dir := path.Dir(f.Path); dir != string(f.SuiteType) {
			t.Errorf("%s: suite_type %q in folder %q", f.Path, f.SuiteType, dir)
		}

		var cases []struct {
			ID string `yaml:"id"`
		}

		if err := f.Tests.Decode(&cases); err != nil {
			t.Fatalf("%s: %v", f.Path, err)
		}

		for _, c := range cases {
			if c.ID == "" {
				t.Errorf("%s: case without id", f.Path)
				continue
			}

			if prev, ok := ids[c.ID]; ok {
				t.Errorf("case id %q in both %s and %s", c.ID, prev, f.Path)
			}

			ids[c.ID] = f.Path
		}
	}
}

// TestTemplateRefsExist checks that every template_ref of an apply case names
// a template file of the suite.
func TestTemplateRefsExist(t *testing.T) {
	t.Parallel()

	files, err := Files()
	if err != nil {
		t.Fatal(err)
	}

	type ref struct {
		ProviderID string `yaml:"providerId"`
		ServiceID  string `yaml:"serviceId"`
	}

	for _, f := range files {
		if f.SuiteType != Apply {
			continue
		}

		var cases []struct {
			ID    string `yaml:"id"`
			Input struct {
				TemplateRef *ref `yaml:"template_ref"`
			} `yaml:"input"`
		}

		if err := f.Tests.Decode(&cases); err != nil {
			t.Fatalf("%s: %v", f.Path, err)
		}

		for _, c := range cases {
			r := c.Input.TemplateRef
			if r == nil {
				continue
			}

			if _, err := Template(r.ProviderID, r.ServiceID); err != nil {
				t.Errorf("%s: case %s: template_ref %s/%s: %v", f.Path, c.ID, r.ProviderID, r.ServiceID, err)
			}
		}
	}
}
