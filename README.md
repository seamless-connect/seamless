# Seamless Connect

**Open Infrastructure for Domain Operations and Agent Bootstrapping**

Open-source Go libraries, CLI and hosted services for
[Domain Connect](https://www.domainconnect.org/): apply a service provider's
DNS template to any zone, at providers with or without native Domain Connect
support.

See the [use cases and protocols](https://seamlessconnect.org/use-cases/)
and the [canonical project description](https://github.com/seamless-connect/.github/blob/main/PROJECT-DESCRIPTION.md).

> Status: early development. Packages and APIs change without notice until
> the first tagged release.

```sh
go get go.seamlessconnect.org/seamless
```

## Layout

| Package | What it does | State |
| --- | --- | --- |
| [`dc/signature`](dc/signature) | Signs and verifies apply requests; reads signing keys from DNS | Passes its compliance cases |
| [`dc/dnszone`](dc/dnszone) | DNS record model: records in presentation format, TXT strings, name canonicalisation and validation | In use |
| [`dc/template`](dc/template) | Template model and validation: properties, records, variables, crit | Passes its compliance cases |
| [`dc/spf`](dc/spf) | SPF terms, rules and the term-level merge of SPFM template records | In use |
| [`dc/apply`](dc/apply) | Applies a template to a zone: variables, checks, conflict rules, record sharing, TTLs, SPF merging, redirects, signed requests | Passes its compliance cases that need no record ownership |
| [`dc/discovery`](dc/discovery) | Finds a domain's DNS provider and its Domain Connect settings; asks whether it supports a template | In use |
| [`registry`](registry) | Finds Domain Connect templates in an in-memory copy of the public Templates repository, which it checks for changes every 10 minutes | Not used yet |
| [`provider`](provider) | Finds the DNS provider of a domain without Domain Connect: the one provider Seamless has a driver for whose name servers the domain uses | Not used yet |
| [`provider/dnsimple`](provider/dnsimple) | DNSimple driver: gets an access token through OAuth, checks that the account holds a zone and reads its records | Reads zones for the preview; writing records comes next |
| [`provider/domainchief`](provider/domainchief) | Domain Chief driver: gets an access token to one domain through Account Chief's OAuth with PKCE and reads its records | Reads zones for the preview; writing records comes next |
| `cmd/seamless` | CLI and MCP server | Planned |
| [`cmd/seamlessd`](cmd/seamlessd) | Runs the hosted services. The Domain Connect endpoint hands each request off to the domain's own provider. The playground has a domain checker that shows what discovery finds. Image `ghcr.io/seamless-connect/seamlessd`; deployment in [`deploy/datum`](deploy/datum) | On staging at `connect.staging.seamlessconnect.org` and `playground.staging.seamlessconnect.org` |

The `dc/...` packages implement Domain Connect itself and import no web
framework, so other projects can use them directly.

## Compliance suite

The Domain Connect behaviour is tested against the implementation-agnostic
compliance suite from
[DomainConnectApplyZone](https://github.com/Domain-Connect/DomainConnectApplyZone),
vendored in [`internal/compliance/suite`](internal/compliance/suite) (MIT).
[`SOURCE`](internal/compliance/suite/SOURCE) names the upstream commit. To
update it:

```sh
make compliance-sync REF=master   # or a tag, commit or refs/pull/<n>/head
```

## Development

Go 1.26 or newer.

```sh
make test    # tests with the race detector
make lint    # golangci-lint, same version as CI
make check   # everything CI runs
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

[Apache-2.0](LICENSE). The vendored compliance suite keeps its own
[MIT licence](internal/compliance/suite/LICENSE).
