// Package seal seals small values, such as the state of a sign-in that
// waits for a DNS provider, so they can travel through the user's browser
// in a cookie and come back unread and unchanged. This keeps the service
// free of server-side sessions. Sealed values are not for URLs, which end
// up in logs and browser history.
//
// A [Box] seals with AES-256-GCM. Each sealed value carries its expiry and
// is bound to a purpose, so a value sealed for one use does not open for
// another. A Box holds one or more keys: the first seals, and all of them
// open, so a key can be replaced without breaking values in flight.
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
)

// KeySize is the size of a key in bytes.
const KeySize = 32

// version is the first byte of a sealed value, so the format can change.
const version = 1

// overhead is what AES-GCM with a random nonce adds to a value: a 12-byte
// nonce and a 16-byte tag.
const overhead = 12 + 16

// maxSealed bounds the sealed values Open decodes, the most a browser
// keeps in a cookie.
const maxSealed = 4096

// Errors returned by this package, to be tested with [errors.Is].
var (
	// ErrKey is returned for a key that is not KeySize bytes, and for keys
	// that cannot be parsed.
	ErrKey = errors.New("seal: invalid key")
	// ErrOpen is returned for a value that does not open: it was sealed
	// with another key or for another purpose, was changed, or is not a
	// sealed value at all.
	ErrOpen = errors.New("seal: value does not open")
	// ErrExpired is returned for a value that opens but has expired.
	ErrExpired = errors.New("seal: value expired")
)

// Box seals and opens values. Make one with [New].
type Box struct {
	aeads []cipher.AEAD
}

// New returns a Box that seals with the first key and opens with any of
// them. Each key must be KeySize random bytes.
func New(keys ...[]byte) (*Box, error) {
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: no key", ErrKey)
	}

	b := &Box{aeads: make([]cipher.AEAD, 0, len(keys))}

	for i, key := range keys {
		if len(key) != KeySize {
			return nil, fmt.Errorf("%w: key %d has %d bytes, not %d", ErrKey, i+1, len(key), KeySize)
		}

		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, fmt.Errorf("%w: key %d: %w", ErrKey, i+1, err)
		}

		aead, err := cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return nil, fmt.Errorf("%w: key %d: %w", ErrKey, i+1, err)
		}

		b.aeads = append(b.aeads, aead)
	}

	return b, nil
}

// ParseKeys returns the keys in s: standard base64 keys separated by
// commas, such as the output of "openssl rand -base64 32". Spaces around a
// key are ignored. The error never quotes a key.
func ParseKeys(s string) ([][]byte, error) {
	var keys [][]byte

	for i, field := range strings.Split(s, ",") {
		key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(field))
		if err != nil {
			return nil, fmt.Errorf("%w: key %d is not base64", ErrKey, i+1)
		}

		if len(key) != KeySize {
			return nil, fmt.Errorf("%w: key %d has %d bytes, not %d", ErrKey, i+1, len(key), KeySize)
		}

		keys = append(keys, key)
	}

	return keys, nil
}

// SealedLen returns the length of the value Seal returns for a value of n
// bytes. Browsers keep a cookie of up to 4,096 bytes, name included, so a
// caller that puts a sealed value in a cookie checks its length first.
func SealedLen(n int) int {
	return base64.RawURLEncoding.EncodedLen(1 + 8 + n + overhead)
}

// Seal returns value sealed for purpose until expires, to the millisecond,
// as URL-safe base64 without padding; [SealedLen] gives its length. Anyone
// can see the length, nothing else.
func (b *Box) Seal(purpose string, value []byte, expires time.Time) string {
	aead := b.aeads[0]

	plain := binary.BigEndian.AppendUint64(make([]byte, 0, 8+len(value)), uint64(expires.UnixMilli()))
	plain = append(plain, value...)

	out := make([]byte, 1, 1+len(plain)+aead.Overhead())
	out[0] = version
	out = aead.Seal(out, nil, plain, additional(purpose)) //nolint:gosec // G407: NewGCMWithRandomNonce takes a nil nonce and makes a random one.

	return base64.RawURLEncoding.EncodeToString(out)
}

// Open returns the value in sealed. It returns an error wrapping ErrOpen
// when sealed does not open with one of the keys for purpose, and one
// wrapping ErrExpired when its expiry is not after now.
func (b *Box) Open(purpose, sealed string, now time.Time) ([]byte, error) {
	// Strict decoding still skips line breaks.
	if len(sealed) > maxSealed || strings.ContainsAny(sealed, "\r\n") {
		return nil, ErrOpen
	}

	data, err := base64.RawURLEncoding.Strict().DecodeString(sealed)
	if err != nil || len(data) == 0 || data[0] != version {
		return nil, ErrOpen
	}

	for _, aead := range b.aeads {
		plain, err := aead.Open(nil, nil, data[1:], additional(purpose))
		if err != nil {
			continue
		}

		if expires := int64(binary.BigEndian.Uint64(plain)); now.UnixMilli() >= expires { //nolint:gosec // G115: undoes the conversion in Seal.
			return nil, ErrExpired
		}

		return plain[8:], nil
	}

	return nil, ErrOpen
}

// additional returns the data a value is bound to besides its key: the
// format version, so a later format cannot read this one's values as its
// own, and the purpose.
func additional(purpose string) []byte {
	return append([]byte{version}, purpose...)
}
