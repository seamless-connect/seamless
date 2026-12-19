package main

import (
	"errors"
	"log/slog"
	"testing"

	"go.seamlessconnect.org/seamless/internal/connect"
)

func TestRunConfig(t *testing.T) {
	log := slog.New(slog.DiscardHandler)

	t.Setenv("SEAMLESS_BASE_URL", "")

	for _, args := range [][]string{nil, {"-base-url", "http://connect.example.org"}} {
		if err := run(log, args); !errors.Is(err, connect.ErrConfig) {
			t.Errorf("run(%q) = %v, want ErrConfig", args, err)
		}
	}

	if err := run(log, []string{"-unknown"}); err == nil {
		t.Error("run accepted an unknown flag")
	}
}

func TestEnvOr(t *testing.T) {
	t.Setenv("SEAMLESS_TEST", "")

	if got := envOr("SEAMLESS_TEST", ":8080"); got != ":8080" {
		t.Errorf("envOr unset = %q", got)
	}

	t.Setenv("SEAMLESS_TEST", ":9000")

	if got := envOr("SEAMLESS_TEST", ":8080"); got != ":9000" {
		t.Errorf("envOr set = %q", got)
	}
}
