# Phase 1 skeleton image: static Go build into a distroless runtime.
# Base images digest-pinned 2026-11-17 (scaffold review L-1).

# --- build ---
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
WORKDIR /src
ARG TARGETOS
ARG TARGETARCH
COPY go.mod go.sum ./
COPY cmd/ cmd/
COPY internal/ internal/
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags='-s -w' -o /out/weftplane-registry ./cmd/registry

# --- run ---
# Distroless + nonroot: no shell, no package manager, minimal attack surface.
# No HEALTHCHECK instruction: liveness/readiness are Kubernetes HTTP probes
# (/healthz, /readyz) configured in chart/templates/deployment.yaml.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/weftplane-registry /weftplane-registry
# Container default :9443 (design-registry.md §9); the T0 chart profile
# overrides PORT to :8080 with TLS off (documented delta).
EXPOSE 9443
USER nonroot:nonroot
ENTRYPOINT ["/weftplane-registry"]
