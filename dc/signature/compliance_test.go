package signature_test

import (
	"errors"
	"testing"

	"go.seamlessconnect.org/seamless/dc/signature"
	"go.seamlessconnect.org/seamless/internal/compliance"
)

func TestCompliancePublicKey(t *testing.T) {
	t.Parallel()

	for _, c := range compliance.Cases[compliance.PublicKeyCase](t, compliance.PublicKey) {
		t.Run(c.ID, func(t *testing.T) {
			t.Parallel()

			records := make([]string, len(c.Input.TXTRecords))
			for i, strs := range c.Input.TXTRecords {
				records[i] = joinStrings(strs)
			}

			got, err := signature.AssembleKey(records)

			switch want := c.Expect.Key; {
			case want == nil && err == nil:
				t.Errorf("AssembleKey = %q, want no key (%s)", got, c.Description)
			case want == nil && !errors.Is(err, signature.ErrKeyNotFound):
				t.Errorf("AssembleKey error = %v, want ErrKeyNotFound", err)
			case want != nil && err != nil:
				t.Errorf("AssembleKey error = %v, want key (%s)", err, c.Description)
			case want != nil && got != *want:
				t.Errorf("AssembleKey = %q, want %q", got, *want)
			}
		})
	}
}

func TestComplianceVerifySignature(t *testing.T) {
	t.Parallel()

	for _, c := range compliance.Cases[compliance.VerifySignatureCase](t, compliance.VerifySignature) {
		t.Run(c.ID, func(t *testing.T) {
			t.Parallel()

			err := signature.Verify(t.Context(), c.Input.DNS, c.Input.SyncPubKeyDomain, c.Input.QueryString)
			switch {
			case c.Expect.Valid && err != nil:
				t.Errorf("Verify = %v, want valid (%s)", err, c.Description)
			case !c.Expect.Valid && err == nil:
				t.Errorf("Verify = nil, want invalid (%s)", c.Description)
			case !c.Expect.Valid && !errors.Is(err, signature.ErrInvalidSignature):
				t.Errorf("Verify error = %v, does not wrap ErrInvalidSignature", err)
			}
		})
	}
}

func joinStrings(strs []string) string {
	var n int
	for _, s := range strs {
		n += len(s)
	}

	b := make([]byte, 0, n)
	for _, s := range strs {
		b = append(b, s...)
	}

	return string(b)
}
