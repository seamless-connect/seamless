# Keep in step with .github/workflows/ci.yml.
GOLANGCI_LINT_VERSION := v2.16.0

.PHONY: check test lint fmt vuln tidy cover compliance-sync

## check: everything CI runs, before opening a pull request
check: lint test tidy vuln

test:
	go test -race -shuffle=on ./...

lint:
	go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) run

fmt:
	go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) fmt

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

tidy:
	go mod tidy -diff
	go mod verify

cover:
	go test -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out

## compliance-sync REF=<ref>: vendor the compliance suite from DomainConnectApplyZone
compliance-sync:
	scripts/sync-compliance.sh $(REF)
