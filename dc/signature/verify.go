package signature

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// Verify checks the signature of a received apply request of the
// synchronous flow (draft-05 Section 8.3.4). rawQuery is the query string
// exactly as received, without the leading '?', with sig and key included.
// The public key is read from <key>.<syncPubKeyDomain>.
//
// It returns nil when the signature verifies, and otherwise an error
// wrapping ErrInvalidSignature and, where it applies, the more specific
// error of this package.
func Verify(ctx context.Context, r Resolver, syncPubKeyDomain, rawQuery string) error {
	q, err := SplitQuery(rawQuery)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}

	if q.Data == "" || q.Sig == "" || q.Key == "" {
		return fmt.Errorf("%w: %w", ErrInvalidSignature, ErrMissingSignature)
	}

	pub, err := FetchPublicKey(ctx, r, q.Key, syncPubKeyDomain)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}

	return VerifyData(pub, q.Data, q.Sig)
}

// VerifyData checks sig, a base64 signature, over data with pub. sig may be
// given as received (percent-encoded), percent-decoded, or form-decoded
// ('+' turned into a space); this is unambiguous because base64 has neither
// '%' nor a space. Once decoded it must be strict standard base64.
func VerifyData(pub *rsa.PublicKey, data, sig string) error {
	raw, err := decodeSig(sig)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}

	digest := sha256.Sum256([]byte(data))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], raw); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}

	return nil
}

func decodeSig(sig string) ([]byte, error) {
	s, err := percentDecode(sig)
	if err != nil {
		return nil, fmt.Errorf("sig: %w", err)
	}

	s = strings.ReplaceAll(s, " ", "+")
	// The standard decoder skips CR and LF; a signature must not contain them.
	if strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("sig contains a line break")
	}

	raw, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("sig is not base64: %w", err)
	}

	return raw, nil
}

// Sign signs data, a query string without sig and key, and returns the
// base64 signature.
func Sign(priv *rsa.PrivateKey, data string) (string, error) {
	digest := sha256.Sum256([]byte(data))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("signature: sign: %w", err)
	}

	return base64.StdEncoding.EncodeToString(sig), nil
}

// SignQuery signs a query string and returns it with the sig and key
// parameters appended, ready to use in an apply URL. key is the label the
// public key is published under. The query must not be empty and must not
// hold sig or key already: Verify would reject the result.
func SignQuery(priv *rsa.PrivateKey, key, query string) (string, error) {
	if !ValidKeyLabel(key) {
		return "", fmt.Errorf("%w: %q", ErrInvalidKeyLabel, key)
	}

	if query == "" {
		return "", fmt.Errorf("%w: empty query, nothing to sign", ErrMalformedQuery)
	}

	q, err := SplitQuery(query)
	if err != nil {
		return "", err
	}

	if q.Data != query {
		return "", fmt.Errorf("%w: query already has a sig or key parameter", ErrMalformedQuery)
	}

	sig, err := Sign(priv, query)
	if err != nil {
		return "", err
	}

	return query + "&sig=" + url.QueryEscape(sig) + "&key=" + key, nil
}
