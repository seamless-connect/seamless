// Command seamlessd runs Seamless Connect's hosted services on one address,
// each on its own host name:
//
//   - the Domain Connect endpoint, a transparent hand-off proxy to each
//     domain's own Domain Connect provider (see internal/connect);
//   - the playground, web pages for trying Domain Connect against real
//     domains (see internal/playground). It is optional.
//
// Usage:
//
//	seamlessd -connect-url https://connect.seamlessconnect.org [-playground-url https://playground.seamlessconnect.org] [-addr :8080]
//
// Each flag can also be set in the environment: SEAMLESS_CONNECT_URL,
// SEAMLESS_PLAYGROUND_URL and SEAMLESS_ADDR. Each service answers requests
// whose host is the host of its URL; GET /healthz answers on any host.
// seamlessd serves plain HTTP: TLS ends in front of it. It logs JSON lines
// to standard output and stops cleanly on SIGINT or SIGTERM.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"go.seamlessconnect.org/seamless/dc/discovery"
	"go.seamlessconnect.org/seamless/internal/connect"
	"go.seamlessconnect.org/seamless/internal/playground"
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
	connectURL := flags.String("connect-url", os.Getenv("SEAMLESS_CONNECT_URL"), "public https URL of the Domain Connect service")
	playgroundURL := flags.String("playground-url", os.Getenv("SEAMLESS_PLAYGROUND_URL"), "public https URL of the playground; empty to leave it out")
	addr := flags.String("addr", envOr("SEAMLESS_ADDR", ":8080"), "address to listen on")

	if err := flags.Parse(args); err != nil {
		return err
	}

	handler, err := newHandler(log, *connectURL, *playgroundURL)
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

	log.Info("seamlessd listening", "addr", *addr, "connectURL", *connectURL, "playgroundURL", *playgroundURL)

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

// errNoService means no service is configured.
var errNoService = errors.New("seamlessd: no service configured")

// errURL means a service URL is not valid.
var errURL = errors.New("seamlessd: invalid service URL")

// newHandler routes each request to the service on its host, and answers
// health checks on any host. playgroundURL may be empty.
func newHandler(log *slog.Logger, connectURL, playgroundURL string) (http.Handler, error) {
	if connectURL == "" {
		return nil, fmt.Errorf("%w: set -connect-url", errNoService)
	}

	dc, err := connect.New(connect.Config{
		BaseURL:   connectURL,
		Discovery: &discovery.Client{Resolver: net.DefaultResolver, HTTP: connect.HTTPClient()},
		Logger:    log,
	})
	if err != nil {
		return nil, err
	}

	u, _ := url.Parse(connectURL) // connect.New checked it

	connectHost := strings.ToLower(u.Hostname())

	mux := http.NewServeMux()
	mux.Handle(connectHost+"/", dc)

	if playgroundURL != "" {
		if err := addPlayground(mux, log, playgroundURL, connectHost); err != nil {
			return nil, err
		}
	}

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		log.LogAttrs(r.Context(), slog.LevelInfo, "request for an unknown host", slog.String("host", r.Host))
		http.NotFound(w, r)
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte("ok\n"))

			return
		}

		mux.ServeHTTP(w, r)
	}), nil
}

// addPlayground serves the playground on the host of playgroundURL, which
// must differ from taken, the host of the Domain Connect endpoint.
func addPlayground(mux *http.ServeMux, log *slog.Logger, playgroundURL, taken string) error {
	u, err := url.Parse(playgroundURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("%w: -playground-url %q is not an https URL of a host", errURL, playgroundURL)
	}

	host := strings.ToLower(u.Hostname())
	if host == taken {
		return fmt.Errorf("%w: -playground-url has the host of -connect-url", errURL)
	}

	pg, err := playground.New(playground.Config{
		Discovery:   &discovery.Client{Resolver: net.DefaultResolver, HTTP: connect.HTTPClient()},
		NameServers: net.DefaultResolver,
		Logger:      log,
	})
	if err != nil {
		return err
	}

	mux.Handle(host+"/", pg)

	return nil
}

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}

	return fallback
}
