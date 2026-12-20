package connect

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"go.seamlessconnect.org/seamless/dc/discovery"
)

func TestErrorKind(t *testing.T) {
	tests := []struct {
		err  error
		want string
	}{
		{nil, ""},
		{fmt.Errorf("%w for example.com", discovery.ErrNoRecord), "no record"},
		{errors.Join(fmt.Errorf("%w: a", discovery.ErrZoneNotFound), fmt.Errorf("%w: b", discovery.ErrEndpoint)), "end-point failed"},
		{fmt.Errorf("%w: %w", discovery.ErrEndpoint, discovery.ErrBlocked), "blocked"},
		{errors.New("lookup of example.com failed"), "other"},
	}

	for _, tt := range tests {
		if got := errorKind(tt.err); got != tt.want {
			t.Errorf("errorKind(%v) = %q, want %q", tt.err, got, tt.want)
		}
	}
}

func TestRedacted(t *testing.T) {
	tests := []struct {
		err    error
		domain string
		want   string
	}{
		{errors.New("dnsimple: records of example.org: status 402"), "example.org", "dnsimple: records of <domain>: status 402"},
		{errors.New("zone Example.ORG. and www.EXAMPLE.org"), "example.org.", "zone <domain>. and www.<domain>"},
		{errors.New("records of xn--bcher-kva.example and bücher.example"), "Bücher.example", "records of <domain> and <domain>"},
		{errors.New("records of a.example.org.example.org"), "example.org.example.org", "records of a.<domain>"},
		{errors.New("no domain here"), "example.org", "no domain here"},
		{errors.New("a.b (c) example.org"), "a.b (c)", "<domain> example.org"},
		{errors.New("plain"), "", "plain"},
		{errors.New(strings.Repeat("é", 300)), "example.org", strings.Repeat("é", 250) + "..."},
		{errors.New(strings.Repeat("x", 499) + "é"), "example.org", strings.Repeat("x", 499) + "..."},
	}

	for _, tt := range tests {
		if got := redacted(tt.err, tt.domain); got != tt.want {
			t.Errorf("redacted(%q, %q) = %q; want %q", tt.err, tt.domain, got, tt.want)
		}
	}
}
