package dnsimple

import (
	"context"

	"go.seamlessconnect.org/seamless/dc/dnszone"
	"go.seamlessconnect.org/seamless/provider"
)

// Driver works with a DNSimple account for one sign-in: the user
// authorizes OAuth, and the code that comes back reads a zone once. It
// keeps no access token. OAuth is required.
type Driver struct {
	OAuth *OAuth
}

// Provider describes DNSimple; see [Provider].
func (d *Driver) Provider() provider.Provider { return Provider() }

// RedirectURL is where DNSimple sends the user back after they sign in:
// the RedirectURL of d.OAuth.
func (d *Driver) RedirectURL() string { return d.OAuth.RedirectURL }

// AuthorizeURL returns the page where the user authorizes d.OAuth; see
// [OAuth.AuthorizeURL]. DNSimple takes neither PKCE nor access limited to
// one zone, so the code verifier and the zone are not used.
func (d *Driver) AuthorizeURL(state, _, _ string) (string, error) {
	return d.OAuth.AuthorizeURL(state)
}

// Zone trades the code that came back with state for access to the
// account the user picked, checks that the account holds zone, and
// returns the zone's records. Errors wrap those of package provider. The
// code verifier is not used.
func (d *Driver) Zone(ctx context.Context, code, state, _, zone string) ([]dnszone.Record, error) {
	token, err := d.OAuth.Exchange(ctx, code, state)
	if err != nil {
		return nil, err
	}

	c := d.OAuth.Client(token)
	if err := c.CheckZone(ctx, zone); err != nil {
		return nil, err
	}

	return c.Records(ctx, zone)
}
