package apply

import (
	"errors"
	"testing"
)

func TestResolverName(t *testing.T) {
	tests := []struct {
		host, in, want string
	}{
		{"", "@", "@"},
		{"", "", "@"},
		{"", "www", "www"},
		{"", "www.example.com.", "www"},
		{"", "example.com.", "@"},
		{"", "www.example.net.", "www.example.net."},
		{"", "www.notexample.com.", "www.notexample.com."},
		{"", "*", "*"},
		{"", "*.www", "*.www"},
		{"", "*.example.com.", "*"},
		{"", "*.www.example.com.", "*.www"},
		{"bar", "@", "bar"},
		{"bar", "www", "www.bar"},
		{"bar", "www.example.com.", "www"},
		{"bar", "*", "*.bar"},
		{"bar", "*.www", "*.www.bar"},
		// As the reference implementation: an absolute wildcard name at
		// the domain is placed below the host.
		{"bar", "*.example.com.", "*.bar"},
		{"bar", "%v%", "x.y.bar"},
		{"bar", "%host%.%domain%.", "bar"},
	}

	for _, tt := range tests {
		r := resolver{domain: "example.com", host: tt.host, params: map[string]string{"v": "x.y"}}

		got, err := r.name(tt.in)
		if err != nil || got != tt.want {
			t.Errorf("host %q: name(%q) = %q, %v; want %q", tt.host, tt.in, got, err, tt.want)
		}
	}

	for _, in := range []string{"*.@", "*."} {
		if _, err := (resolver{domain: "example.com"}).name(in); !errors.Is(err, ErrInvalidData) {
			t.Errorf("name(%q): err = %v, want %v", in, err, ErrInvalidData)
		}
	}
}

func TestResolverNumber(t *testing.T) {
	r := resolver{domain: "example.com", params: map[string]string{"p": "10", "z": "010", "big": "65536"}}

	tests := []struct {
		in   string
		want uint64
		err  error
	}{
		{"0", 0, nil},
		{"65535", 65535, nil},
		{"%p%", 10, nil},
		{"65536", 0, ErrInvalidData},
		{"%big%", 0, ErrInvalidData},
		{"010", 0, ErrInvalidData},
		{"%z%", 0, ErrInvalidData},
		{"1%p%", 0, ErrInvalidData},
		{"%%", 0, ErrInvalidData},
		{"%missing%", 0, ErrMissingParameter},
		{"%domain%", 0, ErrInvalidData},
		{"99999999999999999999999", 0, ErrInvalidData},
	}

	for _, tt := range tests {
		got, err := r.number("priority", tt.in, maxUint16)
		if got != tt.want || !errors.Is(err, tt.err) {
			t.Errorf("number(%q) = %d, %v; want %d, %v", tt.in, got, err, tt.want, tt.err)
		}
	}
}
