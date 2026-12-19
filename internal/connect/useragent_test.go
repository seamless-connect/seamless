package connect

import (
	"net/http"
	"testing"
)

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestHTTPClientUserAgent(t *testing.T) {
	c := HTTPClient()

	ua, ok := c.Transport.(userAgent)
	if !ok {
		t.Fatalf("Transport is %T", c.Transport)
	}

	if _, ok := ua.next.(*http.Transport); !ok {
		t.Fatalf("the user agent wraps %T, not the transport of discovery.NewHTTPClient", ua.next)
	}

	var sent string

	ua.next = roundTripper(func(req *http.Request) (*http.Response, error) {
		sent = req.Header.Get("User-Agent")
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: req}, nil
	})

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://dc.example.net/", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := ua.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}

	resp.Body.Close()

	if sent != UserAgent {
		t.Errorf("User-Agent %q, want %q", sent, UserAgent)
	}

	if req.Header.Get("User-Agent") != "" {
		t.Error("RoundTrip changed the caller's request")
	}
}
