// Package signature signs and verifies Domain Connect apply requests and reads
// the signing keys that service providers publish in DNS.
//
// A signed request of the synchronous flow carries two extra query
// parameters: sig, a base64 RSASSA-PKCS1-v1_5 SHA-256 signature, and key, the
// label under the template's syncPubKeyDomain where the public key is
// published. The signed data is the query string exactly as received, minus
// sig and key (draft-ietf-dconn-domainconnect-05 Section 8.3.4). The key is
// published as one or more TXT records of the form p=<index>,a=RS256,d=<data>
// (Section 6.4).
package signature

import (
	"context"
	"errors"
)

// Resolver looks up TXT records. The character-strings of each record are
// concatenated, as [net.Resolver.LookupTXT] does, so a *net.Resolver can be
// used directly.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// Errors returned by this package, to be tested with [errors.Is]. Every error
// of Verify wraps ErrInvalidSignature.
var (
	// ErrInvalidSignature means the request is not validly signed.
	ErrInvalidSignature = errors.New("signature: invalid signature")

	// ErrMissingSignature means sig, key or the signed data is absent.
	ErrMissingSignature = errors.New("signature: missing sig or key")

	// ErrInvalidKeyLabel means key is not a single dc-key-label.
	ErrInvalidKeyLabel = errors.New("signature: invalid key label")

	// ErrKeyNotFound means no usable public key is published at the key name.
	ErrKeyNotFound = errors.New("signature: public key not found")

	// ErrMalformedQuery means the query string cannot be split into its
	// parameters: a malformed percent-escape, or sig or key given twice.
	ErrMalformedQuery = errors.New("signature: malformed query string")
)
