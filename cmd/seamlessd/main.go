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
// For local development the URLs may be http on localhost, 127.0.0.1 or
// [::1]; the services then need hosts of their own, such as localhost for
// one and 127.0.0.1 for the other.
//
// The Domain Connect endpoint applies templates itself, for domains without
// a Domain Connect provider of their own, at the DNS providers it has a
// driver for. Each driver is set up in the environment, secrets only there:
//
//   - SEAMLESS_DNSIMPLE_CLIENT_ID and SEAMLESS_DNSIMPLE_CLIENT_SECRET, the
//     DNSimple OAuth application, whose redirect URL is the connect URL and
//     /oauth/dnsimple/callback, and SEAMLESS_DNSIMPLE_SANDBOX=true for an
//     application at DNSimple's sandbox.
//   - SEAMLESS_DOMAINCHIEF_CLIENT_ID and SEAMLESS_DOMAINCHIEF_CLIENT_SECRET,
//     the Account Chief OAuth client for Domain Chief, whose redirect URL is
//     the connect URL and /oauth/domainchief/callback.
//
// With a driver, SEAMLESS_SESSION_KEYS is required: one or more 32-byte
// keys in standard base64, separated by commas. The first seals the cookie
// that keeps a sign-in at a DNS provider; all of them open it. To rotate,
// deploy "old,new", then "new,old" once every instance runs the first.
// SEAMLESS_TEST_DOMAINS=true lets the drivers claim test domains by name
// (see provider.Registry.WithTestDomains): for staging and local testing
// against a sandbox, never in production.
//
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
	"go.seamlessconnect.org/seamless/internal/seal"
	"go.seamlessconnect.org/seamless/provider/dnsimple"
	"go.seamlessconnect.org/seamless/provider/domainchief"
	"go.seamlessconnect.org/seamless/registry"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	if err := run(log, os.Args[1:]); err != nil {
		log.Error("seamlessd stopped", "error", err.Error())
		os.Exit(1)
	}
}

// config is what seamlessd runs with.
type config struct {
	connectURL, playgroundURL string

	testDomains bool
	sessionKeys string

	dnsimpleClientID, dnsimpleClientSecret string
	dnsimpleSandbox                        bool

	domainchiefClientID, domainchiefClientSecret string
}

// envConfig reads the settings that are only in the environment.
func envConfig() config {
	return config{
		testDomains:          os.Getenv("SEAMLESS_TEST_DOMAINS") == "true",
		sessionKeys:          os.Getenv("SEAMLESS_SESSION_KEYS"),
		dnsimpleClientID:     os.Getenv("SEAMLESS_DNSIMPLE_CLIENT_ID"),
		dnsimpleClientSecret: os.Getenv("SEAMLESS_DNSIMPLE_CLIENT_SECRET"),
		dnsimpleSandbox:      os.Getenv("SEAMLESS_DNSIMPLE_SANDBOX") == "true",

		domainchiefClientID:     os.Getenv("SEAMLESS_DOMAINCHIEF_CLIENT_ID"),
		domainchiefClientSecret: os.Getenv("SEAMLESS_DOMAINCHIEF_CLIENT_SECRET"),
	}
}

func run(log *slog.Logger, args []string) error {
	cfg := envConfig()

	flags := flag.NewFlagSet("seamlessd", flag.ContinueOnError)
	flags.StringVar(&cfg.connectURL, "connect-url", os.Getenv("SEAMLESS_CONNECT_URL"), "public https URL of the Domain Connect service")
	flags.StringVar(&cfg.playgroundURL, "playground-url", os.Getenv("SEAMLESS_PLAYGROUND_URL"), "public https URL of the playground; empty to leave it out")
	addr := flags.String("addr", envOr("SEAMLESS_ADDR", ":8080"), "address to listen on")

	if err := flags.Parse(args); err != nil {
		return err
	}

	handler, err := newHandler(log, cfg)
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

	log.Info("seamlessd listening", "addr", *addr, "connectURL", cfg.connectURL, "playgroundURL", cfg.playgroundURL,
		"dnsimple", cfg.dnsimpleClientID != "", "dnsimpleSandbox", cfg.dnsimpleSandbox,
		"domainchief", cfg.domainchiefClientID != "", "testDomains", cfg.testDomains)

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

// errDriver means a driver is not set up correctly.
var errDriver = errors.New("seamlessd: invalid driver configuration")

// newHandler routes each request to the service on its host, and answers
// health checks on any host. cfg.playgroundURL may be empty.
func newHandler(log *slog.Logger, cfg config) (http.Handler, error) {
	if cfg.connectURL == "" {
		return nil, fmt.Errorf("%w: set -connect-url", errNoService)
	}

	cc := connect.Config{
		BaseURL:   cfg.connectURL,
		Discovery: &discovery.Client{Resolver: net.DefaultResolver, HTTP: connect.HTTPClient()},
		Logger:    log,
	}

	if err := addDrivers(&cc, cfg); err != nil {
		return nil, err
	}

	dc, err := connect.New(cc)
	if err != nil {
		return nil, err
	}

	u, _ := url.Parse(cfg.connectURL) // connect.New checked it

	connectHost := strings.ToLower(u.Hostname())

	mux := http.NewServeMux()
	mux.Handle(connectHost+"/", dc)

	if cfg.playgroundURL != "" {
		if err := addPlayground(mux, log, cfg, connectHost, cc.Drivers); err != nil {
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

// addDrivers adds the drivers that cfg sets up to cc, with what they need.
func addDrivers(cc *connect.Config, cfg config) error {
	var drivers []connect.Driver

	switch on, err := client("DNSIMPLE", cfg.dnsimpleClientID, cfg.dnsimpleClientSecret); {
	case err != nil:
		return err
	case on:
		drivers = append(drivers, &dnsimple.Driver{OAuth: &dnsimple.OAuth{
			HTTP:         dnsimple.NewHTTPClient(),
			ClientID:     cfg.dnsimpleClientID,
			ClientSecret: cfg.dnsimpleClientSecret,
			RedirectURL:  connect.CallbackURL(cfg.connectURL, dnsimple.Provider().ID),
			Sandbox:      cfg.dnsimpleSandbox,
		}})
	}

	switch on, err := client("DOMAINCHIEF", cfg.domainchiefClientID, cfg.domainchiefClientSecret); {
	case err != nil:
		return err
	case on:
		drivers = append(drivers, &domainchief.Driver{OAuth: &domainchief.OAuth{
			HTTP:         domainchief.NewHTTPClient(),
			ClientID:     cfg.domainchiefClientID,
			ClientSecret: cfg.domainchiefClientSecret,
			RedirectURL:  connect.CallbackURL(cfg.connectURL, domainchief.Provider().ID),
		}})
	}

	if drivers == nil {
		return nil
	}

	keys, err := seal.ParseKeys(cfg.sessionKeys)
	if err != nil {
		return fmt.Errorf("%w: SEAMLESS_SESSION_KEYS: %w", errDriver, err)
	}

	sessions, err := seal.New(keys...)
	if err != nil {
		return fmt.Errorf("%w: SEAMLESS_SESSION_KEYS: %w", errDriver, err)
	}

	cc.Drivers = drivers
	cc.NameServers = net.DefaultResolver
	cc.TestDomains = cfg.testDomains
	cc.Templates = &registry.Client{HTTP: &http.Client{}}
	cc.Sessions = sessions
	cc.Resolver = net.DefaultResolver

	return nil
}

// client reports whether the OAuth client of a driver is set up, in
// SEAMLESS_<name>_CLIENT_ID and _CLIENT_SECRET: both or neither.
func client(name, id, secret string) (bool, error) {
	switch {
	case id == "" && secret != "":
		return false, fmt.Errorf("%w: SEAMLESS_%s_CLIENT_SECRET without SEAMLESS_%s_CLIENT_ID", errDriver, name, name)
	case id != "" && secret == "":
		return false, fmt.Errorf("%w: set SEAMLESS_%s_CLIENT_SECRET", errDriver, name)
	}

	return id != "", nil
}

// addPlayground serves the playground on the host of cfg.playgroundURL,
// which must differ from taken, the host of the Domain Connect endpoint.
// With drivers, the playground links to the endpoint to try the flow.
func addPlayground(mux *http.ServeMux, log *slog.Logger, cfg config, taken string, drivers []connect.Driver) error {
	playgroundURL := cfg.playgroundURL

	u, err := url.Parse(playgroundURL)
	if err != nil || !webScheme(u) || u.Hostname() == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("%w: -playground-url %q is not an https URL of a host", errURL, playgroundURL)
	}

	host := strings.ToLower(u.Hostname())
	if host == taken {
		return fmt.Errorf("%w: -playground-url has the host of -connect-url", errURL)
	}

	pc := playground.Config{
		Discovery:   &discovery.Client{Resolver: net.DefaultResolver, HTTP: connect.HTTPClient()},
		NameServers: net.DefaultResolver,
		Logger:      log,
	}

	for _, d := range drivers {
		pc.ConnectURL = cfg.connectURL
		pc.TestDomains = cfg.testDomains
		pc.DNSProviders = append(pc.DNSProviders, d.Provider().Name)
	}

	pg, err := playground.New(pc)
	if err != nil {
		return err
	}

	mux.Handle(host+"/", pg)

	return nil
}

// webScheme reports whether u is https, or http on the local machine, for
// development.
func webScheme(u *url.URL) bool {
	if u.Scheme == "http" {
		h := u.Hostname()

		return h == "localhost" || h == "127.0.0.1" || h == "::1"
	}

	return u.Scheme == "https"
}

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}

	return fallback
}
