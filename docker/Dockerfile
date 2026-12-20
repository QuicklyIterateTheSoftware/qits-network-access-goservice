# qits-network-access-goservice: unified Go image carrying three static binaries:
#   - /work/qits-network-access-goservice          (the HTTP/TLS service)
#   - /work/node-tunnel/qits-node-tunnel           (served by GET /network-access/api/nodes/qits-node-tunnel)
#   - /work/companion/qits-access-companion        (workstation companion, run as uid 65532 with /state)
#
# Build from the repository root:
#
#     docker build -f docker/Dockerfile --build-arg QITS_DOMAIN=wohlben.eu \
#       --build-arg QITS_VERSION=2026.1220.0 \
#       --secret id=qits-client-id,src=<file> --secret id=qits-client-secret,src=<file> .

ARG QITS_DOMAIN=wohlben.eu

# --- build: three static Go binaries ----------------------------------------------------------
FROM registry.qits.${QITS_DOMAIN}/hub/library/golang:1.27 AS build
ARG QITS_DOMAIN
ARG QITS_VERSION=0.0.0-dev
ARG GOPROXY
ARG GONOSUMDB
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=secret,id=qits-client-id \
    --mount=type=secret,id=qits-client-secret \
    set -eu; \
    GOPROXY="${GOPROXY:-https://registry.qits.$QITS_DOMAIN/artifacts/go/go,https://registry.qits.$QITS_DOMAIN/artifacts/go/golang,off}"; \
    GONOSUMDB="${GONOSUMDB:-qits.$QITS_DOMAIN}"; \
    export GOPROXY GONOSUMDB; \
    id="$(cat /run/secrets/qits-client-id 2>/dev/null || true)"; \
    secret="$(cat /run/secrets/qits-client-secret 2>/dev/null || true)"; \
    if [ -n "$secret" ]; then \
      NETRC=/tmp/qits-netrc; export NETRC; \
      (umask 077; printf 'machine registry.qits.%s login %s password %s\n' \
        "$QITS_DOMAIN" "$id" "$secret" > "$NETRC"); \
    fi; \
    status=0; \
    go mod download || status=$?; \
    rm -f /tmp/qits-netrc; \
    exit "$status"
COPY . .
RUN GOPROXY=off go build -trimpath -ldflags "-s -w -X main.version=${QITS_VERSION}" \
      -o /out/qits-network-access-goservice ./cmd/qits-network-access-goservice \
 && GOPROXY=off go build -trimpath -ldflags '-s -w' \
      -o /out/qits-node-tunnel ./cmd/qits-node-tunnel \
 && GOPROXY=off go build -trimpath -ldflags '-s -w' \
      -o /out/qits-access-companion ./cmd/qits-access-companion

# --- runtime ----------------------------------------------------------------------------------
FROM registry.qits.${QITS_DOMAIN}/redhat/ubi9/ubi-minimal:9.6
WORKDIR /work

RUN curl --version >/dev/null \
    && mkdir -p /work/node-tunnel /work/companion \
    && mkdir -m 0700 /state \
    && chown 65532:65532 /state

COPY --from=build --chown=1001:root /out/qits-network-access-goservice /work/qits-network-access-goservice
COPY --from=build --chown=1001:root /out/qits-node-tunnel /work/node-tunnel/qits-node-tunnel
COPY --from=build --chown=1001:root /out/qits-access-companion /work/companion/qits-access-companion

ENV HOME=/tmp
EXPOSE 8080 443
USER 1001
ENTRYPOINT ["/work/qits-network-access-goservice"]
