# Contributing

## Pull requests

- Keep a pull request to one change. Open an issue first for anything that
  changes a public API or adds a dependency.
- `make check` passes locally before you push. CI runs the same checks and
  the `CI OK` job must pass to merge.
- New behaviour comes with tests. Domain Connect behaviour is tested against
  the compliance suite first; add unit tests for what the suite does not
  cover.

## Code

- Idiomatic Go: `gofmt`, `go vet` and the linters in `.golangci.yml`. A
  `//nolint` needs the linter name and a reason.
- Blank lines separate the steps of a function: after a block that is
  followed by more code, and between unrelated groups of statements. A
  function that does several things is split into helpers.
- Packages are named for what they provide and read well at the call site
  (`signature.Verify`). Avoid names clients use as variables.
- Exported identifiers have doc comments. Packages that implement the
  protocol cite the section of the Domain Connect draft they follow.
- Errors wrap a sentinel the caller can test with `errors.Is`; messages
  start with the package name and have no trailing punctuation.
- No global state. Network access (DNS, HTTP) goes through an interface the
  caller passes in, so tests never touch the network.
- Dependencies: the standard library first. Every new module needs a reason
  in the pull request.

## Test data

Tests use documentation values only: `example.com`, `example.net`,
`*.example`, the addresses of RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`,
`203.0.113.0/24`) and RFC 3849 (`2001:db8::/32`). Never put a real customer's
domain, address or host name in a test or fixture. Keys are generated in the
test.

## Compliance suite

`internal/compliance/suite` is vendored and never edited by hand. Fix a
problem upstream in DomainConnectApplyZone, then run `make compliance-sync`.
