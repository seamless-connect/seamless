package signature_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"

	"go.seamlessconnect.org/seamless/dc/signature"
)

// testKey returns an RSA key generated once per test binary.
var testKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}

	return k
})

// publish returns a resolver that serves pub at name, split into TXT
// records of at most size characters of key data each.
func publish(t *testing.T, name string, pub any, size int) txtMap {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}

	material := base64.StdEncoding.EncodeToString(der)
	var records []string
	for i := 0; len(material) > 0; i++ {
		n := min(size, len(material))
		records = append(records, fmt.Sprintf("p=%d,a=RS256,d=%s", i, material[:n]))
		material = material[n:]
	}

	// Keyed by the absolute name: a lookup of a relative name finds nothing.
	return txtMap{strings.TrimSuffix(name, ".") + ".": records}
}

type txtMap map[string][]string

func (m txtMap) LookupTXT(_ context.Context, name string) ([]string, error) {
	if r, ok := m[name]; ok {
		return r, nil
	}

	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func TestSignAndVerify(t *testing.T) {
	t.Parallel()

	priv := testKey()
	dns := publish(t, "_dck1.keys.example.net", &priv.PublicKey, 200)
	query := "domain=example.com&host=www&IP=192.0.2.1&note=a%20b+c"

	signed, err := signature.SignQuery(priv, "_dck1", query)
	if err != nil {
		t.Fatal(err)
	}

	if err := signature.Verify(t.Context(), dns, "keys.example.net", signed); err != nil {
		t.Fatalf("Verify(signed) = %v", err)
	}

	tests := []struct {
		name  string
		query string
		want  error
	}{
		{"value changed", strings.Replace(signed, "192.0.2.1", "192.0.2.2", 1), signature.ErrInvalidSignature},
		{"parameter added", "x=1&" + signed, signature.ErrInvalidSignature},
		{"no sig", query + "&key=_dck1", signature.ErrMissingSignature},
		{"no key", strings.TrimSuffix(signed, "&key=_dck1"), signature.ErrMissingSignature},
		{"other key label", strings.Replace(signed, "key=_dck1", "key=_dck2", 1), signature.ErrKeyNotFound},
		{"key with a dot", strings.Replace(signed, "key=_dck1", "key=_dck1.keys", 1), signature.ErrInvalidKeyLabel},
		{"key twice", signed + "&key=_dck1", signature.ErrMalformedQuery},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := signature.Verify(t.Context(), dns, "keys.example.net", tt.query)
			if !errors.Is(err, tt.want) {
				t.Errorf("Verify = %v, want %v", err, tt.want)
			}

			if !errors.Is(err, signature.ErrInvalidSignature) {
				t.Errorf("Verify = %v, does not wrap ErrInvalidSignature", err)
			}
		})
	}
}

func TestVerifyDataSigEncodings(t *testing.T) {
	t.Parallel()

	priv := testKey()
	data := "domain=example.com&host=www"
	sig, err := signature.Sign(priv, data)
	if err != nil {
		t.Fatal(err)
	}

	for name, s := range map[string]string{
		"base64":       sig,
		"percent":      strings.NewReplacer("+", "%2B", "/", "%2F", "=", "%3D").Replace(sig),
		"form decoded": strings.ReplaceAll(sig, "+", " "),
	} {
		if err := signature.VerifyData(&priv.PublicKey, data, s); err != nil {
			t.Errorf("%s: VerifyData = %v", name, err)
		}
	}

	for name, s := range map[string]string{
		"line break":       sig[:10] + "\n" + sig[10:],
		"bad escape":       "%2G" + sig,
		"non-base64":       "!" + sig[1:],
		"missing padding?": strings.TrimRight(sig, "="),
	} {
		if strings.HasSuffix(name, "?") && !strings.HasSuffix(sig, "=") {
			continue // a 2048-bit signature has no padding to remove
		}

		if err := signature.VerifyData(&priv.PublicKey, data, s); err == nil {
			t.Errorf("%s: VerifyData = nil, want error", name)
		}
	}
}

func TestFetchPublicKeyRejectsNonRSA(t *testing.T) {
	t.Parallel()

	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	dns := publish(t, "_dck1.keys.example.net", &ec.PublicKey, 400)
	_, err = signature.FetchPublicKey(t.Context(), dns, "_dck1", "keys.example.net")
	if !errors.Is(err, signature.ErrKeyNotFound) {
		t.Errorf("FetchPublicKey = %v, want ErrKeyNotFound", err)
	}
}

func TestSignQueryRejectsUnverifiableQueries(t *testing.T) {
	t.Parallel()

	priv := testKey()
	for _, query := range []string{"", "domain=example.com&key=_old", "domain=example.com&sig=abc", "a=1&%6Bey=_old", "a=%zz&key=x"} {
		if signed, err := signature.SignQuery(priv, "_dck1", query); !errors.Is(err, signature.ErrMalformedQuery) {
			t.Errorf("SignQuery(%q) = %q, %v; want ErrMalformedQuery", query, signed, err)
		}
	}
}

func TestSplitQuery(t *testing.T) {
	t.Parallel()

	tests := []struct {
		raw     string
		want    signature.SignedQuery
		wantErr bool
	}{
		{raw: "a=1&sig=abc&key=_dck1", want: signature.SignedQuery{Data: "a=1", Sig: "abc", Key: "_dck1"}},
		{raw: "sig=abc&a=%41&key=_dck1&b", want: signature.SignedQuery{Data: "a=%41&b", Sig: "abc", Key: "_dck1"}},
		{raw: "%73ig=abc&a=1", want: signature.SignedQuery{Data: "a=1", Sig: "abc"}},
		{raw: "a=1&key=%5Fdck1", want: signature.SignedQuery{Data: "a=1", Key: "_dck1"}},
		{raw: "a=1+2&sig=x%2By", want: signature.SignedQuery{Data: "a=1+2", Sig: "x%2By"}},
		{raw: "", want: signature.SignedQuery{}},
		{raw: "sig=a&sig=b", wantErr: true},
		{raw: "a%zz=1", wantErr: true},
		{raw: "key=%zz", wantErr: true},
	}

	for _, tt := range tests {
		got, err := signature.SplitQuery(tt.raw)
		if tt.wantErr {
			if !errors.Is(err, signature.ErrMalformedQuery) {
				t.Errorf("SplitQuery(%q) error = %v, want ErrMalformedQuery", tt.raw, err)
			}

			continue
		}

		if err != nil || got != tt.want {
			t.Errorf("SplitQuery(%q) = %+v, %v; want %+v", tt.raw, got, err, tt.want)
		}
	}
}

func TestValidKeyLabel(t *testing.T) {
	t.Parallel()

	for label, want := range map[string]bool{
		"_dck1":                       true,
		"_dcpubkeyv1":                 true,
		"key1":                        true,
		"xn--bcher-kva":               true,
		"_-a":                         true,
		strings.Repeat("a", 63):       true,
		"_" + strings.Repeat("a", 62): true,
		"":                            false,
		"_":                           false,
		"-key":                        false,
		"key-":                        false,
		"a.b":                         false,
		"_a_b":                        false,
		"k_y":                         false,
		"kéy":                         false,
		strings.Repeat("a", 64):       false,
		"_" + strings.Repeat("a", 63): false,
	} {
		if got := signature.ValidKeyLabel(label); got != want {
			t.Errorf("ValidKeyLabel(%q) = %v, want %v", label, got, want)
		}
	}
}

func ExampleSignQuery() {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}

	signed, err := signature.SignQuery(priv, "_dck1", "domain=example.com&IP=192.0.2.1")
	if err != nil {
		panic(err)
	}

	fmt.Println(strings.HasPrefix(signed, "domain=example.com&IP=192.0.2.1&sig="))
	fmt.Println(strings.HasSuffix(signed, "&key=_dck1"))
	// Output:
	// true
	// true
}
