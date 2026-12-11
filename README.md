# qits-idp-goservice

Go implementation of the qits platform identity provider (`qits-idp`), replacing the native Quarkus `qits-idp-service` (ticket `qits-3710`).

## Responsibilities

- OIDC discovery (`GET /idp/.well-known/openid-configuration`), JWKS (`GET /idp/jwks`), RS256 signing keys, `/idp/authorize` (PKCE S256 for `qits-git-workstation`, `qits-cli`, `qits-landing-dev`, `qits-spa`), and `/idp/token` (`client_credentials`, `authorization_code`, rotating `refresh_token`, RFC 8693 `token-exchange`).
- Service clients (`/idp/api/service-clients`), commissioned clients (`/idp/api/clients`), opaque `qits_tok_*` commissioned tokens (`/idp/api/tokens`, `/idp/api/tokens/introspect`), session introspection (`/idp/api/sessions/introspect`), and unclaimed service client GC (`/idp/api/gc/service-clients`).
- User accounts (`/idp/api/users`, `/idp/api/user-subjects`, `UserDeleted` eventstream publish), invite/register tokens (`/idp/api/register-tokens`), passwords (`bcrypt:$2a$10$...`), WebAuthn passkeys (X.509 SPKI DER + COSE alg ID), opaque `qits-session` cookies, remembered devices (`__Host-qits-device`), and workstation refresh-token families.
- Serves `qits-idp-frontend` at `/idp/` with strict protocol-prefix isolation and `StaticCacheControl` headers.
- Direct ingress TLS on `:443` with in-memory certificate reload (`tlscert.Holder`), plain HTTP on `:8080`, and `AnonymousSurfaceReadiness` on `/idp/q/health/ready`.

## Cutover Proxy (`QITS_IDP_JAVA_ORIGIN`)

During the `qits-3710` migration, `internal/upstream` proxies requests for secrets/identities not yet present in `qits_idp_goservice` (signing keys, service clients, commissioned clients/tokens, sessions, remembered devices, users, register tokens, authorization codes, refresh tokens) to legacy Java `qits-idp` (`QITS_IDP_JAVA_ORIGIN`, default `http://<env>-qits-idp:8080`, set `off` to disable) and merges legacy JWKS keys into `/idp/jwks`.

## Development

```bash
sqlc generate && sqlc diff && sqlc vet
go vet ./...
go test -race ./...
```
