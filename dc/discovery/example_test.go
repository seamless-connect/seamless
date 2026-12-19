package discovery_test

import (
	"context"
	"fmt"
	"log"
	"net"

	"go.seamlessconnect.org/seamless/dc/discovery"
)

// Discover the DNS provider of a domain and check that it supports a
// template before linking to its synchronous flow.
func Example() {
	ctx := context.Background()
	c := discovery.Client{Resolver: net.DefaultResolver, HTTP: discovery.NewHTTPClient()}

	settings, err := c.Discover(ctx, "example.com")
	if err != nil {
		log.Fatal(err)
	}

	ok, err := c.Supported(ctx, settings, "service.example", "website")
	if err != nil {
		log.Fatal(err)
	}

	if ok && settings.URLSyncUX != "" {
		fmt.Printf("apply at %s through %s\n", settings.DisplayName(), settings.URLSyncUX)
	}
}
