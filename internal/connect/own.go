package connect

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"go.seamlessconnect.org/seamless/dc/apply"
	"go.seamlessconnect.org/seamless/dc/dnszone"
	"go.seamlessconnect.org/seamless/dc/signature"
	dctemplate "go.seamlessconnect.org/seamless/dc/template"
	"go.seamlessconnect.org/seamless/internal/seal"
	"go.seamlessconnect.org/seamless/provider"
	"go.seamlessconnect.org/seamless/registry"
)

// This file is the service as a Domain Connect provider itself, for domains
// without a provider of their own at a DNS provider Seamless has a driver
// for:
//
//   - GET /v2/{domain}/settings answers with settings of its own, as the
//     provider seamlessconnect.org.
//   - GET /v2/domainTemplates/providers/{providerId}/services/{serviceId}
//     answers whether Seamless can apply the template (Section 8.2).
//   - The apply URL checks the request, keeps it in a sealed cookie and
//     sends the user to sign in at the DNS provider.
//   - GET /oauth/{driver}/callback is where the DNS provider sends the user
//     back. It reads the zone and shows the changes the template makes. It
//     changes nothing yet, and keeps no access to the account.

// Seamless's identity as a Domain Connect provider.
const (
	ownProviderID   = "seamlessconnect.org"
	ownProviderName = "Seamless Connect"
)

const (
	// flowTTL is how long a user has to sign in at the DNS provider.
	flowTTL = 10 * time.Minute
	// flowPurpose binds the sealed flow cookie to its use.
	flowPurpose = "connect flow 1"
	// maxCookie bounds the flow cookie, name and value; browsers keep
	// 4096 bytes.
	maxCookie = 4000
)

// own is the configuration of the service as a provider itself.
type own struct {
	registry  *provider.Registry
	drivers   map[string]Driver
	templates Templates
	sessions  *seal.Box
	resolver  signature.Resolver
	now       func() time.Time
}

func newOwn(cfg Config, base string) (*own, error) {
	if cfg.NameServers == nil || cfg.Templates == nil || cfg.Sessions == nil || cfg.Resolver == nil {
		return nil, fmt.Errorf("%w: drivers need NameServers, Templates, Sessions and Resolver", ErrConfig)
	}

	o := &own{
		drivers:   map[string]Driver{},
		templates: cfg.Templates,
		sessions:  cfg.Sessions,
		resolver:  cfg.Resolver,
		now:       cfg.Now,
	}

	if o.now == nil {
		o.now = time.Now
	}

	providers := make([]provider.Provider, 0, len(cfg.Drivers))

	for _, d := range cfg.Drivers {
		p := d.Provider()
		if want := CallbackURL(base, p.ID); d.RedirectURL() != want {
			return nil, fmt.Errorf("%w: the redirect URL of %s is %q; want %q", ErrConfig, p.ID, d.RedirectURL(), want)
		}

		o.drivers[p.ID] = d
		providers = append(providers, p)
	}

	reg, err := provider.NewRegistry(cfg.NameServers, providers...)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfig, err)
	}

	if cfg.TestDomains {
		reg = reg.WithTestDomains()
	}

	o.registry = reg

	return o, nil
}

// claim returns the driver's claim on a domain that discovery found no
// provider for (err), or nil.
func (s *server) claim(ctx context.Context, r *http.Request, domain string, err error) *provider.Claim {
	if s.own == nil || status(err) != http.StatusNotFound {
		return nil
	}

	c, err := s.own.registry.Discover(ctx, domain)
	if err != nil {
		note(r, slog.String("claim", claimKind(err)))

		return nil
	}

	note(r, slog.String("dnsProvider", ownProviderID), slog.String("driver", c.Provider.ID))

	return c
}

// ownSettings answers the settings end-point for a domain claimed by a
// driver: Seamless is its Domain Connect provider.
func (s *server) ownSettings(w http.ResponseWriter, c *provider.Claim) {
	out := map[string]any{
		"providerId":          ownProviderID,
		"providerName":        ownProviderName,
		"providerDisplayName": c.Provider.Name + " via " + ownProviderName,
		"urlSyncUX":           s.base + "/sync",
		"urlAPI":              s.base,
	}

	if len(c.NameServers) > 0 {
		out["nameServers"] = c.NameServers
	}

	body, err := json.Marshal(out)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

// supported answers whether Seamless applies a template (draft-05 Section
// 8.2): 200 when it does, 404 when it does not, 503 when the templates
// cannot be read.
func (s *server) supported(w http.ResponseWriter, r *http.Request) {
	providerID, serviceID := r.PathValue("providerId"), r.PathValue("serviceId")
	note(r, slog.String("providerId", providerID), slog.String("serviceId", serviceID))

	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()

	t, err := s.own.templates.Template(ctx, providerID, serviceID)

	switch {
	case errors.Is(err, registry.ErrFetch):
		note(r, slog.String("outcome", "templates unavailable"))
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
	case err != nil || unsupported(t) != "":
		note(r, slog.String("outcome", "not supported"))
		http.NotFound(w, r)
	default:
		note(r, slog.String("outcome", "supported"))
		w.WriteHeader(http.StatusOK)
	}
}

// unsupported returns why Seamless cannot apply t in the synchronous flow,
// or "" when it can.
func unsupported(t *dctemplate.Template) string {
	if t.SyncBlock {
		return "syncBlock"
	}

	for _, rec := range t.Records {
		if rec.Type == dnszone.TypeREDIR301 || rec.Type == dnszone.TypeREDIR302 {
			return "redirect"
		}
	}

	return ""
}

// template returns the template of an apply, or answers with a page about
// a that says why there is none.
func (s *server) template(ctx context.Context, w http.ResponseWriter, r *http.Request, a about, providerID, serviceID string) (*dctemplate.Template, bool) {
	t, err := s.own.templates.Template(ctx, providerID, serviceID)

	switch {
	case errors.Is(err, registry.ErrFetch):
		s.page(w, r, http.StatusServiceUnavailable, a, "templates unavailable", "Try again in a moment",
			"Seamless Connect could not load this service's Domain Connect template.", nextLater)

		return nil, false
	case err == nil && unsupported(t) != "":
		note(r, slog.String("unsupported", unsupported(t)))

		fallthrough
	case err != nil:
		s.page(w, r, http.StatusNotFound, a, "template not supported", "Service not supported",
			"Seamless Connect does not support this service's Domain Connect template yet.", nextByHand)

		return nil, false
	}

	return t, true
}

// flow is what the service keeps of an apply while the user signs in at
// the DNS provider, sealed in a cookie.
type flow struct {
	Driver     string `json:"d"`
	Domain     string `json:"z"`
	ProviderID string `json:"p"`
	ServiceID  string `json:"s"`
	// Query is the apply request's query string, as received, and Signed
	// says that it carries a valid signature of the service provider.
	Query  string `json:"q"`
	Signed bool   `json:"g,omitempty"`
	// State ties the DNS provider's answer to this browser, and Verifier
	// is the PKCE code verifier of the sign-in.
	State    string `json:"t"`
	Verifier string `json:"v"`
}

// applyOwn handles an apply request for a domain claimed by a driver. It
// checks the request against the template, so that a link that cannot work
// fails before the user signs in, keeps it in a sealed cookie, and sends
// the user to sign in at the DNS provider.
func (s *server) applyOwn(ctx context.Context, w http.ResponseWriter, r *http.Request, c *provider.Claim) {
	providerID, serviceID := r.PathValue("providerId"), r.PathValue("serviceId")

	a := about{Domain: c.Domain, Provider: c.Provider.Name, query: r.URL.RawQuery}

	t, ok := s.template(ctx, w, r, a, providerID, serviceID)
	if !ok {
		return
	}

	a.t = t

	req, err := s.request(c.Domain, r.URL.RawQuery)
	if err == nil {
		_, err = apply.Template(ctx, t, nil, req)
	}

	if err != nil {
		// A request that fails after its signature is verified may still
		// send the user back.
		a.signed = !errors.Is(err, apply.ErrSignature) && s.signed(ctx, t, r.URL.RawQuery)
		s.applyFailed(w, r, a, err)

		return
	}

	// apply.Template verified the signature that t requires.
	a.signed = t.SyncPubKeyDomain != ""

	f := flow{
		Driver:     c.Provider.ID,
		Domain:     c.Domain,
		ProviderID: providerID,
		ServiceID:  serviceID,
		Query:      r.URL.RawQuery,
		Signed:     a.signed,
		State:      rand.Text(),
		Verifier:   verifier(),
	}

	var value bytes.Buffer

	enc := json.NewEncoder(&value)
	enc.SetEscapeHTML(false)

	if err := enc.Encode(f); err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	cookie := &http.Cookie{ //nolint:gosec // G124: Secure is off only for http on localhost, in development.
		Name:     s.cookieName(),
		Value:    s.own.sessions.Seal(flowPurpose, value.Bytes(), s.own.now().Add(flowTTL)),
		Path:     "/",
		MaxAge:   int(flowTTL / time.Second),
		Secure:   s.secure,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}

	if len(cookie.Name)+len(cookie.Value) > maxCookie {
		s.page(w, r, http.StatusBadRequest, a, "link too long", "This link is too long",
			"Seamless Connect cannot keep a link this long while you sign in at your DNS provider.", nextBrokenLink)

		return
	}

	location, err := s.own.drivers[c.Provider.ID].AuthorizeURL(f.State, f.Verifier, f.Domain)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	note(r, slog.String("outcome", "sign in"))
	http.SetCookie(w, cookie)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", location)
	w.WriteHeader(http.StatusFound)
}

// authorizeErrors are the error codes an authorization end-point sends
// back (RFC 6749 Section 4.1.2.1 and RFC 9396 Section 5). Only these are
// logged: the parameter comes from the browser.
var authorizeErrors = map[string]bool{
	"invalid_request":               true,
	"unauthorized_client":           true,
	"unsupported_response_type":     true,
	"invalid_scope":                 true,
	"server_error":                  true,
	"temporarily_unavailable":       true,
	"invalid_authorization_details": true,
}

// authorizeError returns e to log: an error code of authorizeErrors, or
// "other".
func authorizeError(e string) string {
	if authorizeErrors[e] {
		return e
	}

	return "other"
}

// verifier returns a new PKCE code verifier: 32 random bytes in base64url,
// 43 characters, the shortest RFC 7636 Section 4.1 allows, since it takes
// room in the cookie.
func verifier() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails

	return base64.RawURLEncoding.EncodeToString(b)
}

// cookieName is the name of the flow cookie. Over https it has the
// __Host- prefix, so the browser keeps it to this host, path / and https.
func (s *server) cookieName() string {
	if s.secure {
		return "__Host-seamless-flow"
	}

	return "seamless-flow"
}

// callback is where the DNS provider sends the user back after they sign
// in. It checks that this browser started the sign-in, reads the zone with
// the access the user gave, and shows the changes the template makes.
func (s *server) callback(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("driver")
	note(r, slog.String("driver", name))

	d, ok := s.own.drivers[name]
	if !ok {
		http.NotFound(w, r)
		return
	}

	// The browser drops the cookie, whatever happens. The service keeps no
	// state, so a copy of the cookie works until it expires; the DNS
	// provider's code works once.
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure is off only for http on localhost, in development.
		Name: s.cookieName(), Value: "", Path: "/", MaxAge: -1, Secure: s.secure, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})

	f, ok := s.openFlow(r, name)
	if !ok {
		s.page(w, r, http.StatusBadRequest, about{Provider: d.Provider().Name}, "expired", "This sign-in has expired",
			"Signing in took longer than "+strconv.Itoa(int(flowTTL/time.Minute))+
				" minutes, or it started in another browser.", nextStartAgain)

		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()

	// Whether the request is signed was settled when it was made: the
	// template may have changed since.
	a := about{Domain: f.Domain, Provider: d.Provider().Name, query: f.Query, signed: f.Signed}

	t, ok := s.template(ctx, w, r, a, f.ProviderID, f.ServiceID)
	if !ok {
		return
	}

	a.t = t

	q := r.URL.Query()

	switch e := q.Get("error"); {
	case e == "access_denied":
		declined := nextStartAgain
		declined.description = "user_cancel: access not given"

		s.page(w, r, http.StatusOK, a, "declined", "Access not given",
			"You did not give Seamless Connect access to your "+d.Provider().Name+" account.", declined)

		return
	case e != "":
		// The provider refused the request itself, such as the domain it
		// asks access to: not something the user did.
		note(r, slog.String("providerError", authorizeError(e)))
		s.page(w, r, http.StatusBadGateway, a, "sign-in failed", "The sign-in did not work",
			d.Provider().Name+" could not sign you in for Seamless Connect.", nextLater)

		return
	}

	if q.Get("code") == "" {
		s.page(w, r, http.StatusBadRequest, a, "sign-in refused", "The sign-in did not work",
			d.Provider().Name+" sent you back without access to your account.", nextStartAgain)

		return
	}

	zone, err := d.Zone(ctx, q.Get("code"), f.State, f.Verifier, f.Domain)
	if err != nil {
		s.zoneFailed(w, r, a, err)

		return
	}

	req, err := s.request(f.Domain, f.Query)
	if err != nil {
		s.applyFailed(w, r, a, err)

		return
	}

	res, err := apply.Template(ctx, t, zone, req)
	if err != nil {
		s.applyFailed(w, r, a, err)

		return
	}

	note(r, slog.String("outcome", "preview"), slog.Int("added", len(res.Added)), slog.Int("deleted", len(res.Deleted)))
	s.render(w, r, http.StatusOK, "preview.html", newPreview(t, d.Provider().Name, f.Domain, res,
		s.back(t, f.Query, f.Signed, "access_denied", "read_only: Seamless Connect does not apply changes yet")))
}

// openFlow returns the flow in the request's cookie, when it is for driver
// and the state that came back is its own.
func (s *server) openFlow(r *http.Request, driver string) (*flow, bool) {
	c, err := r.Cookie(s.cookieName())
	if err != nil {
		note(r, slog.String("flow", "no cookie"))

		return nil, false
	}

	value, err := s.own.sessions.Open(flowPurpose, c.Value, s.own.now())
	if err != nil {
		note(r, slog.String("flow", sealKind(err)))

		return nil, false
	}

	var f flow
	if err := json.Unmarshal(value, &f); err != nil || f.Driver != driver {
		note(r, slog.String("flow", "not for this driver"))

		return nil, false
	}

	state := r.URL.Query().Get("state")
	if state == "" || subtle.ConstantTimeCompare([]byte(state), []byte(f.State)) != 1 {
		note(r, slog.String("flow", "state mismatch"))

		return nil, false
	}

	return &f, true
}

// zoneFailed answers with a page about a for an error of Driver.Zone.
func (s *server) zoneFailed(w http.ResponseWriter, r *http.Request, a about, err error) {
	// The detail says which call to the provider failed, and how.
	note(r, slog.String("error", claimKind(err)), slog.String("errorDetail", redacted(err, a.Domain)))

	switch {
	case errors.Is(err, provider.ErrZoneNotFound):
		s.page(w, r, http.StatusNotFound, a, "zone not found", "Domain not in this account",
			"The "+a.Provider+" account you picked does not hold "+a.Domain+".", next{
				Text: "Go back to the service you came from, start again and pick the " +
					a.Provider + " account that holds " + a.Domain + ".",
				// The service learns no more of the user's account.
				code: "access_denied", description: "no access to the domain",
			})
	case errors.Is(err, provider.ErrUnauthorized):
		s.page(w, r, http.StatusBadRequest, a, "sign-in refused", "The sign-in did not work",
			a.Provider+" did not accept the sign-in.", nextStartAgain)
	default:
		s.page(w, r, http.StatusBadGateway, a, "provider failed", "Try again in a moment",
			"Seamless Connect could not read the DNS of "+a.Domain+" at "+a.Provider+".", nextLater)
	}
}

// applyFailed answers with a page about a for an error of apply.Template
// or of reading the request.
func (s *server) applyFailed(w http.ResponseWriter, r *http.Request, a about, err error) {
	note(r, slog.String("error", applyKind(err)))

	msg := "The link does not work with this service's Domain Connect template."

	switch {
	case errors.Is(err, apply.ErrSignature):
		msg = "The link's signature is not valid, so Seamless Connect cannot tell that it comes from the service."
	case errors.Is(err, apply.ErrMissingParameter):
		msg = "The link lacks a value that the service's Domain Connect template needs."
	case errors.Is(err, apply.ErrHostRequired):
		msg = "The link needs a host, such as www, for this service's Domain Connect template."
	case errors.Is(err, errCritical):
		msg = "The link needs a feature that Seamless Connect does not support."
	case errors.Is(err, apply.ErrInvalidData), errors.Is(err, errQuery):
		msg = "A value in the link is not valid."
	}

	s.page(w, r, http.StatusBadRequest, a, "invalid link", "This link doesn't work", msg, nextBrokenLink)
}
