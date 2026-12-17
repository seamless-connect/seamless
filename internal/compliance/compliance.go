// Package compliance loads the Domain Connect compliance suite for tests.
//
// The suite is vendored from DomainConnectApplyZone into the suite directory
// by scripts/sync-compliance.sh; suite/SOURCE names the upstream commit and
// suite/README.md describes the format. Packages that implement part of
// Domain Connect run the cases of their suite type from a _test.go file:
//
//	for _, c := range compliance.Cases[compliance.PublicKeyCase](t, compliance.PublicKey) {
//		t.Run(c.ID, func(t *testing.T) { ... })
//	}
package compliance

import (
	"bytes"
	"embed"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

//go:embed suite
var suiteFS embed.FS

// SuiteType names a kind of suite file (the suite_type key).
type SuiteType string

// The suite types of format version 1.0.
const (
	Apply            SuiteType = "apply"
	ApplySequence    SuiteType = "apply_sequence"
	ValidateTemplate SuiteType = "validate_template"
	VerifySignature  SuiteType = "verify_signature"
	PublicKey        SuiteType = "public_key"
)

// Version is the suite format version this package reads.
const Version = "1.0"

// File is one suite file. Tests holds the cases undecoded; Cases decodes them
// into the case type of the file's suite type.
type File struct {
	Path        string    `yaml:"-"`
	Version     string    `yaml:"version"`
	SuiteType   SuiteType `yaml:"suite_type"`
	Description string    `yaml:"description"`
	Tests       yaml.Node `yaml:"tests"`
}

// Files returns every suite file, sorted by path.
func Files() ([]File, error) {
	var files []File
	err := fs.WalkDir(suiteFS, "suite", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if d.IsDir() || path.Ext(p) != ".yaml" {
			return nil
		}

		data, err := suiteFS.ReadFile(p)
		if err != nil {
			return err
		}

		f := File{Path: strings.TrimPrefix(p, "suite/")}
		if err := decodeStrict(data, &f); err != nil {
			return fmt.Errorf("%s: %w", f.Path, err)
		}

		files = append(files, f)
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, nil
}

// Cases returns the cases of every suite file of type st, decoded into T.
// Unknown keys in a case fail the test, so a suite update that adds fields
// shows up instead of being ignored.
func Cases[T any](tb testing.TB, st SuiteType) []T {
	tb.Helper()
	files, err := Files()
	if err != nil {
		tb.Fatalf("load compliance suite: %v", err)
	}

	var cases []T
	for _, f := range files {
		if f.SuiteType != st {
			continue
		}

		var batch []T
		if err := decodeNodeStrict(&f.Tests, &batch); err != nil {
			tb.Fatalf("%s: %v", f.Path, err)
		}

		cases = append(cases, batch...)
	}

	if len(cases) == 0 {
		tb.Fatalf("compliance suite has no %s cases", st)
	}

	return cases
}

// Template returns a template file of the suite (templates/<providerId>.<serviceId>.json).
func Template(providerID, serviceID string) ([]byte, error) {
	return suiteFS.ReadFile(path.Join("suite", "templates", providerID+"."+serviceID+".json"))
}

func decodeStrict(data []byte, v any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	return dec.Decode(v)
}

// decodeNodeStrict decodes a node with unknown fields rejected. yaml.Node.Decode
// has no strict mode, so the node is encoded again and decoded strictly.
func decodeNodeStrict(n *yaml.Node, v any) error {
	data, err := yaml.Marshal(n)
	if err != nil {
		return err
	}

	if err := decodeStrict(data, v); err != nil {
		return fmt.Errorf("decode cases: %w", err)
	}

	return nil
}
