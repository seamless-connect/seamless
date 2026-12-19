package connect

import (
	"errors"
	"fmt"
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
