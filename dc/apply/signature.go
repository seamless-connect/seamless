package apply

import (
	"context"
	"fmt"

	"go.seamlessconnect.org/seamless/dc/dnszone"
	"go.seamlessconnect.org/seamless/dc/signature"
	"go.seamlessconnect.org/seamless/dc/template"
)

// verify checks the signature of a request for a template with
// syncPubKeyDomain (draft-05 Section 8.3.4). In the synchronous flow the
// request must be signed. In the asynchronous flow a signature is
// optional, but checked when the query string carries sig or key.
func verify(ctx context.Context, t *template.Template, req Request) error {
	if t.SyncPubKeyDomain == "" {
		return nil
	}

	q, err := signature.SplitQuery(req.Query)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrSignature, err)
	}

	// SplitQuery removes only the sig and key parameters.
	if req.Async && q.Data == req.Query {
		return nil
	}

	if req.Resolver == nil {
		return fmt.Errorf("%w: a signature to verify and no Request.Resolver", ErrUnsupported)
	}

	// The key name is looked up in A-label form. Parse has checked that
	// syncPubKeyDomain is a dc-pubkey-domain.
	keys, err := dnszone.CanonicalName(t.SyncPubKeyDomain)
	if err != nil {
		return fmt.Errorf("%w: syncPubKeyDomain: %w", ErrTemplate, err)
	}

	if err := signature.Verify(ctx, req.Resolver, keys, req.Query); err != nil {
		return fmt.Errorf("%w: %w", ErrSignature, err)
	}

	return nil
}
