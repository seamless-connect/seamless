package seal_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"go.seamlessconnect.org/seamless/internal/seal"
)

var (
	key1 = bytes.Repeat([]byte{1}, seal.KeySize)
	key2 = bytes.Repeat([]byte{2}, seal.KeySize)
	now  = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
)

func box(t *testing.T, keys ...[]byte) *seal.Box {
	t.Helper()

	b, err := seal.New(keys...)
	if err != nil {
		t.Fatal(err)
	}

	return b
}

func TestRoundTrip(t *testing.T) {
	b := box(t, key1)

	for _, value := range [][]byte{[]byte("state"), {}, bytes.Repeat([]byte{0xff}, 2900)} {
		sealed := b.Seal("oauth", value, now.Add(time.Minute))
		if strings.ContainsAny(sealed, "+/=") {
			t.Errorf("sealed %q is not URL-safe base64 without padding", sealed)
		}

		if data, err := base64.RawURLEncoding.DecodeString(sealed); err != nil || data[0] != 1 {
			t.Errorf("sealed %q does not start with format version 1", sealed)
		}

		got, err := b.Open("oauth", sealed, now)
		if err != nil || !bytes.Equal(got, value) {
			t.Errorf("%d bytes: got %d bytes, %v", len(value), len(got), err)
		}
	}
}

func TestSealIsRandom(t *testing.T) {
	b := box(t, key1)

	first, second := b.Seal("oauth", []byte("x"), now), b.Seal("oauth", []byte("x"), now)
	if first == second {
		t.Error("sealing twice gave the same value")
	}
}

func TestPurpose(t *testing.T) {
	b := box(t, key1)

	sealed := b.Seal("oauth", []byte("state"), now.Add(time.Minute))
	if got, err := b.Open("other", sealed, now); !errors.Is(err, seal.ErrOpen) || got != nil {
		t.Errorf("got %q, %v; want ErrOpen", got, err)
	}
}

func TestExpiry(t *testing.T) {
	b := box(t, key1)

	sealed := b.Seal("oauth", []byte("state"), now)

	if _, err := b.Open("oauth", sealed, now.Add(-time.Second)); err != nil {
		t.Errorf("a second before expiry: %v", err)
	}

	for _, at := range []time.Time{now, now.Add(time.Hour)} {
		if got, err := b.Open("oauth", sealed, at); !errors.Is(err, seal.ErrExpired) || got != nil {
			t.Errorf("at %v: got %q, %v; want ErrExpired", at, got, err)
		}
	}

	fine := b.Seal("oauth", []byte("state"), now.Add(900*time.Millisecond))
	if _, err := b.Open("oauth", fine, now.Add(899*time.Millisecond)); err != nil {
		t.Errorf("a millisecond before expiry: %v", err)
	}

	if _, err := b.Open("oauth", fine, now.Add(900*time.Millisecond)); !errors.Is(err, seal.ErrExpired) {
		t.Errorf("at expiry, to the millisecond: got %v; want ErrExpired", err)
	}

	old := b.Seal("oauth", []byte("state"), time.Unix(-10, 0))
	if _, err := b.Open("oauth", old, now); !errors.Is(err, seal.ErrExpired) {
		t.Errorf("expiry before 1970: got %v; want ErrExpired", err)
	}
}

func TestKeys(t *testing.T) {
	old, rotated, other := box(t, key1), box(t, key2, key1), box(t, key2)

	sealed := old.Seal("oauth", []byte("state"), now.Add(time.Minute))

	if got, err := rotated.Open("oauth", sealed, now); err != nil || string(got) != "state" {
		t.Errorf("second key: got %q, %v", got, err)
	}

	if _, err := other.Open("oauth", sealed, now); !errors.Is(err, seal.ErrOpen) {
		t.Errorf("other key: got %v; want ErrOpen", err)
	}

	if _, err := other.Open("oauth", rotated.Seal("oauth", []byte("state"), now.Add(time.Minute)), now); err != nil {
		t.Errorf("first key seals: %v", err)
	}
}

func TestTampered(t *testing.T) {
	b := box(t, key1, key2)

	// Four bytes seal to 41, which standard base64 pads, so its encoding
	// always differs from the URL-safe one.
	data, err := base64.RawURLEncoding.DecodeString(b.Seal("oauth", []byte("stat"), now.Add(time.Minute)))
	if err != nil {
		t.Fatal(err)
	}

	for i := range data {
		changed := bytes.Clone(data)
		changed[i] ^= 1

		if _, err := b.Open("oauth", base64.RawURLEncoding.EncodeToString(changed), now); !errors.Is(err, seal.ErrOpen) {
			t.Errorf("byte %d changed: got %v; want ErrOpen", i, err)
		}
	}

	for n := range data {
		if _, err := b.Open("oauth", base64.RawURLEncoding.EncodeToString(data[:n]), now); !errors.Is(err, seal.ErrOpen) {
			t.Errorf("cut to %d bytes: got %v; want ErrOpen", n, err)
		}
	}

	sealed := base64.RawURLEncoding.EncodeToString(data)
	if _, err := b.Open("oauth", sealed, now); err != nil {
		t.Fatalf("the value itself does not open: %v", err)
	}

	for _, s := range []string{"", "not base64!", base64.StdEncoding.EncodeToString(data), sealed[:20] + "\n" + sealed[20:], sealed + strings.Repeat("A", 4096)} {
		if _, err := b.Open("oauth", s, now); !errors.Is(err, seal.ErrOpen) {
			t.Errorf("%q: got %v; want ErrOpen", s, err)
		}
	}
}

func TestNew(t *testing.T) {
	for name, keys := range map[string][][]byte{
		"no key":         nil,
		"short key":      {key1[:31]},
		"long key":       {append(bytes.Clone(key1), 0)},
		"second key bad": {key1, key2[:16]},
	} {
		if b, err := seal.New(keys...); !errors.Is(err, seal.ErrKey) || b != nil {
			t.Errorf("%s: got %v, %v; want ErrKey", name, b, err)
		}
	}
}

func TestParseKeys(t *testing.T) {
	k1, k2 := base64.StdEncoding.EncodeToString(key1), base64.StdEncoding.EncodeToString(key2)

	keys, err := seal.ParseKeys(" " + k2 + " , " + k1)
	if err != nil || len(keys) != 2 || !bytes.Equal(keys[0], key2) || !bytes.Equal(keys[1], key1) {
		t.Errorf("got %v, %v", keys, err)
	}

	for name, s := range map[string]string{
		"empty":        "",
		"empty second": k1 + ",",
		"not base64":   "@@secret@@",
		"URL base64":   strings.NewReplacer("+", "-", "/", "_").Replace(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xfb}, 32))),
		"short":        base64.StdEncoding.EncodeToString(key1[:16]),
	} {
		keys, err := seal.ParseKeys(s)
		if !errors.Is(err, seal.ErrKey) || keys != nil {
			t.Errorf("%s: got %v, %v; want ErrKey", name, keys, err)
		}

		if err != nil && strings.Contains(err.Error(), s) && s != "" {
			t.Errorf("%s: error %q quotes the key", name, err)
		}
	}
}

func TestSealedLen(t *testing.T) {
	b := box(t, key1)

	for _, n := range []int{0, 1, 2, 3, 100, 2981, 2982} {
		if got, want := len(b.Seal("oauth", make([]byte, n), now)), seal.SealedLen(n); got != want {
			t.Errorf("%d bytes: sealed to %d; SealedLen says %d", n, got, want)
		}
	}
}

func TestNotStrict(t *testing.T) {
	b := box(t, key1)

	// 41 bytes leave 4 unused bits in the last character: changing them
	// gives another string for the same bytes, which must not open.
	sealed := b.Seal("oauth", []byte("stat"), now.Add(time.Minute))

	last := strings.IndexByte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", sealed[len(sealed)-1])
	alias := sealed[:len(sealed)-1] + string("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[last^1])

	if _, err := b.Open("oauth", alias, now); !errors.Is(err, seal.ErrOpen) {
		t.Errorf("non-zero padding bits: got %v; want ErrOpen", err)
	}
}

func TestLongestOpens(t *testing.T) {
	b := box(t, key1)

	n := 0
	for seal.SealedLen(n+1) <= 4096 {
		n++
	}

	sealed := b.Seal("oauth", make([]byte, n), now.Add(time.Minute))
	if len(sealed) != 4096 && len(sealed) != 4095 {
		t.Fatalf("sealed %d bytes to %d", n, len(sealed))
	}

	if _, err := b.Open("oauth", sealed, now); err != nil {
		t.Errorf("a sealed value of %d bytes: %v", len(sealed), err)
	}
}
