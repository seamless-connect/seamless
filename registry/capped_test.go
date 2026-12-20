package registry

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func TestCapped(t *testing.T) {
	c := &capped{r: strings.NewReader("0123456789"), left: 4}
	p := make([]byte, 16)

	if n, err := c.Read(p); n != 4 || err != nil || string(p[:n]) != "0123" {
		t.Fatalf("first read: %d, %v, %q; want the 4 bytes allowed", n, err, p[:n])
	}

	if n, err := c.Read(p); n != 0 || !errors.Is(err, errTooLarge) {
		t.Errorf("past the limit: %d, %v; want errTooLarge", n, err)
	}

	c = &capped{r: strings.NewReader("0123"), left: 8}

	if b, err := io.ReadAll(c); err != nil || string(b) != "0123" {
		t.Errorf("under the limit: %q, %v", b, err)
	}
}
