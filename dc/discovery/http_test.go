package discovery

import (
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"testing"
)

func TestPublic(t *testing.T) {
	tests := []struct {
		addr string
		want bool
	}{
		{"192.0.2.1", true},
		{"198.51.100.1", true},
		{"2001:db8::1", true},
		{"::ffff:203.0.113.1", true},
		{"127.0.0.1", false},
		{"127.1.2.3", false},
		{"::1", false},
		{"10.0.0.1", false},
		{"172.16.0.1", false},
		{"192.168.1.1", false},
		{"169.254.169.254", false},
		{"fe80::1", false},
		{"fc00::1", false},
		{"fd00:ec2::254", false},
		{"0.0.0.0", false},
		{"0.1.2.3", false},
		{"::", false},
		{"100.64.0.1", false},
		{"192.0.0.1", false},
		{"198.18.0.1", false},
		{"240.0.0.1", false},
		{"255.255.255.255", false},
		{"224.0.0.1", false},
		{"ff02::1", false},
		{"::ffff:127.0.0.1", false},
		{"::ffff:10.0.0.1", false},
		{"::ffff:100.64.0.1", false},
		{"64:ff9b::c000:201", true},
		{"64:ff9b::7f00:1", false},
		{"64:ff9b::a00:1", false},
		{"64:ff9b::6440:1", false},
		{"64:ff9b::ffff:ffff", false},
		{"64:ff9b::", false},
		{"64:ff9b::a4d:5863%lo", false},
		{"64:ff9b::c000:201%eth0", false},
		{"2001:db8::1%eth0", false},
		{"64:ff9b:1::1", false},
		{"2002:7f00:1::1", false},
		{"2001:0:7f00:1::1", false},
		{"100::1", false},
	}

	for _, tt := range tests {
		if got := public(netip.MustParseAddr(tt.addr)); got != tt.want {
			t.Errorf("public(%s) = %v, want %v", tt.addr, got, tt.want)
		}
	}
}

func TestRefuseInternal(t *testing.T) {
	for _, address := range []string{"127.0.0.1:443", "[::1]:443", "10.0.0.1:443", "[64:ff9b::a4d:5863%lo]:443", "localhost:443", ""} {
		if err := refuseInternal("tcp", address, nil); !errors.Is(err, ErrBlocked) {
			t.Errorf("refuseInternal(%q) = %v, want ErrBlocked", address, err)
		}
	}

	for _, address := range []string{"192.0.2.1:443", "[2001:db8::1]:443", "[64:ff9b::c000:201]:443"} {
		if err := refuseInternal("tcp", address, nil); err != nil {
			t.Errorf("refuseInternal(%q) = %v, want nil", address, err)
		}
	}
}

// TestNewHTTPClientRefuses checks that the client's dialer applies
// refuseInternal. The connection is refused before it is made.
func TestNewHTTPClientRefuses(t *testing.T) {
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://127.0.0.1:1/", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := NewHTTPClient().Do(req)
	if err == nil {
		resp.Body.Close()
	}

	if !errors.Is(err, ErrBlocked) {
		t.Errorf("Do = %v, want ErrBlocked", err)
	}
}

func TestNewHTTPClientSettings(t *testing.T) {
	c := NewHTTPClient()

	tr, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("Transport is %T", c.Transport)
	}

	if tr.Proxy != nil {
		t.Error("the client uses a proxy, which would bypass the address check")
	}

	if c.Timeout == 0 || tr.ResponseHeaderTimeout == 0 || tr.TLSHandshakeTimeout == 0 || tr.MaxResponseHeaderBytes == 0 {
		t.Error("the client has unbounded timeouts or headers")
	}

	if tr.IdleConnTimeout == 0 || tr.MaxIdleConns == 0 {
		t.Error("the client keeps idle connections without bound")
	}
}

func TestCheckRedirect(t *testing.T) {
	request := func(raw string) *http.Request {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}

		return &http.Request{URL: u}
	}

	first := request("https://connect.example.net/")

	tests := []struct {
		name string
		to   string
		via  int
		want error
	}{
		{"https", "https://connect.example.com/", 1, nil},
		{"third redirect", "https://connect.example.com/", 3, nil},
		{"fourth redirect", "https://connect.example.com/", 4, ErrBlocked},
		{"http", "http://connect.example.com/", 1, ErrBlocked},
		{"other scheme", "ftp://connect.example.com/", 1, ErrBlocked},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			via := make([]*http.Request, tt.via)
			for i := range via {
				via[i] = first
			}

			if err := checkRedirect(request(tt.to), via); !errors.Is(err, tt.want) || (tt.want == nil) != (err == nil) {
				t.Errorf("checkRedirect = %v, want %v", err, tt.want)
			}
		})
	}
}
