# The seamlessd image. Build it from the repository root:
#
#	docker build -f cmd/seamlessd/Dockerfile .
#
# The binary is cross-compiled on the build platform, so a multi-platform
# build needs no emulation.
FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build

ARG TARGETOS TARGETARCH
WORKDIR /src

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
	CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
	go build -trimpath -buildvcs=false -ldflags="-s -w" -o /seamlessd ./cmd/seamlessd

# Static: CA certificates and a non-root user, nothing else.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

COPY --from=build /seamlessd /seamlessd

EXPOSE 8080
ENTRYPOINT ["/seamlessd"]
