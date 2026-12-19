package apply_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"testing"

	"go.seamlessconnect.org/seamless/dc/apply"
	"go.seamlessconnect.org/seamless/dc/signature"
)

// keys answers TXT lookups from a map; other names do not exist.
type keys map[string][]string

func (k keys) LookupTXT(_ context.Context, name string) ([]string, error) {
	if txt, ok := k[name]; ok {
		return txt, nil
	}

	return nil, errors.New("no such host")
}

// signedTemplate returns a template with syncPubKeyDomain pubKeyDomain.
func signedTemplate(tb testing.TB, pubKeyDomain string) []byte {
	tb.Helper()

	return []byte(`{"providerId": "provider.example", "providerName": "Provider Example",
		"serviceId": "test", "serviceName": "Test", "syncPubKeyDomain": "` + pubKeyDomain + `",
		"records": [{"type": "A", "host": "@", "pointsTo": "%ip%", "ttl": 300}]}`)
}

func TestTemplateSignature(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	published := []string{"p=0,a=RS256,d=" + base64.StdEncoding.EncodeToString(der)}
	resolver := keys{
		"_dck1.keys.example.net.": published,
		// The U-label syncPubKeyDomain below, in A-label form.
		"_dck1.xn--schlssel-95a.example.net.": published,
	}

	const data = "domain=example.com&ip=192.0.2.1"

	signed, err := signature.SignQuery(priv, "_dck1", data)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		domain   string // syncPubKeyDomain
		query    string
		async    bool
		resolver keys
		want     error
	}{
		{name: "signed", query: signed},
		{name: "signed, U-label key domain", domain: "schlüssel.example.net", query: signed},
		{name: "unsigned", query: data, want: apply.ErrSignature},
		{name: "no query", want: apply.ErrSignature},
		{name: "tampered", query: "domain=example.com&ip=192.0.2.66" + signed[len(data):], want: apply.ErrSignature},
		{name: "key not published", query: signed, resolver: keys{}, want: apply.ErrSignature},
		{name: "async unsigned", query: data, async: true},
		{name: "async signed", query: signed, async: true},
		{name: "async with key only", query: data + "&key=_dck1", async: true, want: apply.ErrSignature},
		{name: "async with empty sig", query: data + "&sig=", async: true, want: apply.ErrSignature},
		{name: "async tampered", query: "domain=example.com&ip=192.0.2.66" + signed[len(data):], async: true, want: apply.ErrSignature},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			domain := tt.domain
			if domain == "" {
				domain = "keys.example.net"
			}

			r := resolver
			if tt.resolver != nil {
				r = tt.resolver
			}

			tmpl := parseRaw(t, signedTemplate(t, domain))

			_, err := apply.Template(t.Context(), tmpl, nil, apply.Request{
				Domain:   "example.com",
				Params:   map[string]string{"ip": "192.0.2.1"},
				Async:    tt.async,
				Query:    tt.query,
				Resolver: r,
			})
			if !errors.Is(err, tt.want) {
				t.Errorf("Template error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestTemplateSignatureWithoutResolver(t *testing.T) {
	tmpl := parseRaw(t, signedTemplate(t, "keys.example.net"))

	_, err := apply.Template(t.Context(), tmpl, nil, apply.Request{
		Domain: "example.com",
		Params: map[string]string{"ip": "192.0.2.1"},
		Query:  "ip=192.0.2.1&sig=c2ln&key=_dck1",
	})
	if !errors.Is(err, apply.ErrUnsupported) {
		t.Errorf("Template error = %v, want ErrUnsupported", err)
	}
}
