package domainchief

import (
	"context"

	"go.seamlessconnect.org/seamless/dc/dnszone"
	"go.seamlessconnect.org/seamless/provider"
)

// Driver works with a Domain Chief team for one sign-in: the user
// authorizes OAuth, and the code that comes back reads a zone once. It
// keeps no access token. OAuth is required.
type Driver struct {
	OAuth *OAuth
}

// Provider describes Domain Chief; see [Provider].
func (d *Driver) Provider() provider.Provider { return Provider() }

// RedirectURL is where Account Chief sends the user back after they sign
// in: the RedirectURL of d.OAuth.
func (d *Driver) RedirectURL() string { return d.OAuth.RedirectURL }

// AuthorizeURL returns the page where the user authorizes d.OAuth to read
// zone, with the PKCE challenge of verifier; see [OAuth.AuthorizeURL].
func (d *Driver) AuthorizeURL(state, verifier, zone string) (string, error) {
	return d.OAuth.AuthorizeURL(state, verifier, zone)
}

// Zone trades the code that came back, with verifier, for access to zone
// in the team the user picked, and returns the records of zone, which the
// team must hold with hosted DNS. Errors wrap those of package provider. state
// is not used: Account Chief does not take it at the token end-point.
func (d *Driver) Zone(ctx context.Context, code, _, verifier, zone string) ([]dnszone.Record, error) {
	token, err := d.OAuth.Exchange(ctx, code, verifier, zone)
	if err != nil {
		return nil, err
	}

	return d.OAuth.Client(token).Records(ctx, zone)
}
