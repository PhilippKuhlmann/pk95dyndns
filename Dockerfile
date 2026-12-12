# PK95 DynDNS as a container for PK95 Core (ghcr.io/philippkuhlmann/pk95-dyndns) or standalone.
# Runs with network_mode host: it reads the host's IPv6 addresses and prefix and talks IPv6 to the
# providers. Admin API on port 8470. No capabilities needed (outgoing connections and /proc only).

# The build stage runs on the builder's platform and cross-compiles (faster than Go under QEMU).
# Pinned patch release (security fixes reach the image only with a new pin).
FROM --platform=$BUILDPLATFORM golang:1.26.12-trixie AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=1.0.0
ARG TARGETOS=linux
ARG TARGETARCH=amd64
# Pure Go (modernc.org/sqlite): static binary, builds for arm64 without cgo.
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
	go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/pk95dyndns .

FROM debian:trixie-slim
RUN apt-get update \
	&& apt-get install -y --no-install-recommends ca-certificates tzdata \
	&& rm -rf /var/lib/apt/lists/*
COPY --from=build /out/pk95dyndns /usr/local/bin/pk95dyndns

# Database and the key for the stored secrets (secret.key) survive a new image.
VOLUME ["/var/lib/pk95dyndns"]
ENV PK95DYNDNS_LISTEN=0.0.0.0:8470 \
	PK95DYNDNS_DATA_DIR=/var/lib/pk95dyndns
EXPOSE 8470
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/pk95dyndns"]
