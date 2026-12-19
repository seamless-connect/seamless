// Command seamlessd runs the hosted Domain Connect endpoint: for now a
// transparent hand-off proxy to each domain's own Domain Connect provider
// (see internal/connect).
//
// Usage:
//
//	seamlessd -base-url https://connect.seamlessconnect.org [-addr :8080]
//
// Each flag can also be set in the environment: SEAMLESS_BASE_URL and
// SEAMLESS_ADDR. It logs JSON lines to standard output and stops cleanly on
// SIGINT or SIGTERM.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"go.seamlessconnect.org/seamless/dc/discovery"
	"go.seamlessconnect.org/seamless/internal/connect"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	if err := run(log, os.Args[1:]); err != nil {
		log.Error("seamlessd stopped", "error", err.Error())
		os.Exit(1)
	}
}

func run(log *slog.Logger, args []string) error {
	flags := flag.NewFlagSet("seamlessd", flag.ContinueOnError)
	baseURL := flags.String("base-url", os.Getenv("SEAMLESS_BASE_URL"), "public https URL of the service")
	addr := flags.String("addr", envOr("SEAMLESS_ADDR", ":8080"), "address to listen on")

	if err := flags.Parse(args); err != nil {
		return err
	}

	handler, err := connect.New(connect.Config{
		BaseURL:   *baseURL,
		Discovery: &discovery.Client{Resolver: net.DefaultResolver, HTTP: connect.HTTPClient()},
		Logger:    log,
	})
	if err != nil {
		return err
	}

	srv := &http.Server{
		Addr:              *addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      40 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()

	log.Info("seamlessd listening", "addr", *addr, "baseURL", *baseURL)

	select {
	case err := <-errc:
		return fmt.Errorf("seamlessd: %w", err)
	case <-ctx.Done():
	}

	shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := srv.Shutdown(shutdown); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("seamlessd: shutdown: %w", err)
	}

	return nil
}

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}

	return fallback
}
