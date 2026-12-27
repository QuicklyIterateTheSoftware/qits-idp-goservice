# qits-idp-goservice: static Go binary + pre-built qits-idp-frontend SPA on UBI minimal.
#
# Build from the repository root (after building webui with `npm ci && npm run build`):
#
#     docker build -f docker/Dockerfile --build-arg QITS_DOMAIN=<domain> \
#       --secret id=qits-client-id,src=<file> --secret id=qits-client-secret,src=<file> .

ARG QITS_DOMAIN=wohlben.eu

# --- build: the static Go binary --------------------------------------------------------------
FROM registry.qits.${QITS_DOMAIN}/hub/library/golang:1.27 AS build
ARG QITS_DOMAIN
ARG GOPROXY
ARG GONOSUMDB
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
WORKDIR /src
COPY . .
RUN test -f webui/dist/qits-platform-spa-idp/browser/index.html || { \
      echo "No built client SPA at webui/dist/qits-platform-spa-idp/browser/index.html." >&2; \
      echo "Run 'npm ci && npm run build' inside webui/ before building the image." >&2; \
      exit 1; \
    }
RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/go/pkg/mod \
    --mount=type=secret,id=qits-client-id \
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
    [ "$status" = 0 ] || exit "$status"; \
    GOPROXY=off go build -trimpath -ldflags '-s -w' -o /out/qits-idp-goservice .

# --- runtime ----------------------------------------------------------------------------------
FROM registry.qits.${QITS_DOMAIN}/redhat/ubi9/ubi-minimal:9.6
WORKDIR /work

RUN curl --version >/dev/null

COPY --from=build --chown=1001:root /out/qits-idp-goservice /work/qits-idp-goservice
COPY --from=build --chown=1001:root /src/webui/dist/qits-platform-spa-idp/browser /work/webui

ENV HOME=/tmp
ENV QITS_IDP_WEBUI_DIR=/work/webui
EXPOSE 8080 443
USER 1001
ENTRYPOINT ["/work/qits-idp-goservice"]
