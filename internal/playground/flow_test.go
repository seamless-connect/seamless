package playground_test

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"go.seamlessconnect.org/seamless/dc/discovery"
	"go.seamlessconnect.org/seamless/internal/playground"
)

func newFlowServer(t *testing.T, cfg playground.Config) http.Handler {
	t.Helper()

	w := ready()
	cfg.Discovery = &discovery.Client{Resolver: &resolver{records: w.records}, HTTP: w.replies}
	cfg.NameServers = w.ns

	h, err := playground.New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	return h
}

func TestFlow(t *testing.T) {
	h := newFlowServer(t, playground.Config{ConnectURL: "https://connect.example.org/", DNSProviders: []string{"Fake DNS"}})

	rec := get(t, h, "/flow")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}

	page := rec.Body.String()
	for _, want := range []string{
		"<title>Try the flow · Seamless Connect playground</title>",
		`<form class="fcard" method="get" action="https://connect.example.org/sync/v2/domainTemplates/providers/exampleservice.domainconnect.org/services/template1/apply">`,
		`<form class="fcard" method="get" action="https://connect.example.org/sync/v2/domainTemplates/providers/exampleservice.domainconnect.org/services/test-template/apply">`,
		`name="domain"`,
		`name="IP" type="text" value="192.0.2.10"`,
		`name="RANDOMTEXT" type="text" value="shm:seamless-playground"`,
		`<a class="on" aria-current="page" href="/flow">Try the flow</a>`,
		`<a href="/">Domain checker</a>`,
		"enter a domain at Fake DNS<small>",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("flow page lacks %s", want)
		}
	}

	if strings.Contains(page, "sandbox test domain") {
		t.Error("flow page mentions test domains without them")
	}

	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "form-action 'self' https://connect.example.org https:;") {
		t.Errorf("CSP %q does not let the forms go to the endpoint", csp)
	}

	withPath := get(t, newFlowServer(t, playground.Config{ConnectURL: "https://connect.example.org/dc/", DNSProviders: []string{"Fake DNS"}}), "/flow")
	if csp := withPath.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self' https://connect.example.org https:;") {
		t.Errorf("CSP %q; want the endpoint's origin, without its path", csp)
	}

	if !strings.Contains(withPath.Body.String(), `action="https://connect.example.org/dc/sync/v2/`) {
		t.Error("the forms do not go to the endpoint's path")
	}

	checker := get(t, h, "/").Body.String()
	if !strings.Contains(checker, `<a href="/flow">Try the flow</a>`) || !strings.Contains(checker, `<a class="on" aria-current="page" href="/">Domain checker</a>`) {
		t.Errorf("checker navigation:\n%s", checker)
	}

	if strings.Contains(get(t, h, "/nope").Body.String(), `class="on"`) {
		t.Error("the not-found page marks a tab")
	}
}

func TestFlowTestDomains(t *testing.T) {
	h := newFlowServer(t, playground.Config{ConnectURL: "http://localhost:8090", TestDomains: true, DNSProviders: []string{"Fake DNS", "Other DNS", "Third DNS"}})

	rec := get(t, h, "/flow")
	if !strings.Contains(rec.Body.String(), "or a sandbox test domain by its name") {
		t.Error("flow page does not mention test domains")
	}

	if !strings.Contains(rec.Body.String(), "enter a domain at Fake DNS, Other DNS or Third DNS<small>") {
		t.Error("flow page does not name the DNS providers")
	}

	two := get(t, newFlowServer(t, playground.Config{ConnectURL: "http://localhost:8090", DNSProviders: []string{"Fake DNS", "Other DNS"}}), "/flow")
	if !strings.Contains(two.Body.String(), "enter a domain at Fake DNS or Other DNS<small>") {
		t.Error("flow page does not name two DNS providers")
	}

	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "form-action 'self' http://localhost:8090 https:;") {
		t.Errorf("CSP %q", rec.Header().Get("Content-Security-Policy"))
	}
}

func TestWithoutFlow(t *testing.T) {
	h := newFlowServer(t, playground.Config{})

	if rec := get(t, h, "/flow"); rec.Code != http.StatusNotFound {
		t.Errorf("/flow: %d; want 404", rec.Code)
	}

	if strings.Contains(get(t, h, "/").Body.String(), "/flow") {
		t.Error("the checker links to the flow page")
	}
}

func TestFlowConfig(t *testing.T) {
	for _, u := range []string{"connect.example.org", "https://", "%zz"} {
		w := ready()

		_, err := playground.New(playground.Config{
			Discovery:    &discovery.Client{Resolver: &resolver{records: w.records}, HTTP: w.replies},
			ConnectURL:   u,
			DNSProviders: []string{"Fake DNS"},
		})
		if !errors.Is(err, playground.ErrConfig) {
			t.Errorf("ConnectURL %q: %v; want ErrConfig", u, err)
		}
	}
}

func TestFlowWithoutDNSProviders(t *testing.T) {
	w := ready()

	_, err := playground.New(playground.Config{
		Discovery:  &discovery.Client{Resolver: &resolver{records: w.records}, HTTP: w.replies},
		ConnectURL: "https://connect.example.org",
	})
	if !errors.Is(err, playground.ErrConfig) {
		t.Errorf("ConnectURL without DNSProviders: %v; want ErrConfig", err)
	}
}
