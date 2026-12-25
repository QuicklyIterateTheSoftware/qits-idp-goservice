# qits-idp-goservice

Go implementation of the qits platform identity provider (`qits-idp`), replacing the native Quarkus `qits-idp-service` (ticket `qits-3710`).

## Responsibilities

- OIDC discovery (`GET /idp/.well-known/openid-configuration`), JWKS (`GET /idp/jwks`), RS256 signing keys, `/idp/authorize` (PKCE S256 for the public clients below), and `/idp/token` (`client_credentials`, `authorization_code`, rotating `refresh_token`, RFC 8693 `token-exchange`).
- Service clients (`/idp/api/service-clients`), commissioned clients (`/idp/api/clients`), opaque `qits_tok_*` commissioned tokens (`/idp/api/tokens`, `/idp/api/tokens/introspect`), session introspection (`/idp/api/sessions/introspect`), and unclaimed service client GC (`/idp/api/gc/service-clients`).
- User accounts (`/idp/api/users`, `/idp/api/user-subjects`, `UserDeleted` eventstream publish), invite/register tokens (`/idp/api/register-tokens`), passwords (`bcrypt:$2a$10$...`), WebAuthn passkeys (X.509 SPKI DER + COSE alg ID), opaque `qits-session` cookies (scoped to `qits.<domain>`), remembered devices (`__Host-qits-device`), and workstation refresh-token families.
- Serves `qits-idp-frontend` at `/idp/` with strict protocol-prefix isolation and `StaticCacheControl` headers.
- Direct ingress TLS on `:443` with in-memory certificate reload (`tlscert.Holder`), plain HTTP on `:8080`, and `AnonymousSurfaceReadiness` on `/idp/q/health/ready`.

## Public clients

Every public client uses PKCE S256 and no secret. Refresh tokens rotate; a reused one revokes its whole family.

| Client (env override) | Kind | `redirect_uri` | Refresh family lifetime | `peer_id` |
|---|---|---|---|---|
| `qits-git-workstation` (`QITS_IDP_WORKSTATION_CLIENT_ID`) | `workstation` | `http://127.0.0.1:<port>/<path>` or `[::1]` | `QITS_IDP_WORKSTATION_REFRESH_TOKEN_TTL` (720h) per rotation | refused |
| `qits-cli` (`QITS_IDP_CLI_CLIENT_ID`) | `cli` | loopback with port, or `/idp/connect/cli` | same | refused |
| `qits-landing-dev` (`QITS_IDP_DEV_SPA_CLIENT_ID`) | `dev_spa` | `http://localhost:<port>/auth/callback` (or loopback IP) | same | refused |
| `qits-spa` (`QITS_IDP_SPA_CLIENT_ID`) | `spa` | `https://<platform host>/auth/callback` | same | refused |
| `qits-android` (`QITS_IDP_ANDROID_CLIENT_ID`) | `android` | exactly `http://127.0.0.1/qits-android/callback` (no port) | the remembered device's: `QITS_IDP_DEVICE_IDLE_TTL` (720h) after the last rotation, never past `QITS_IDP_DEVICE_ABSOLUTE_TTL` (2160h) after first issue | required (UUID) |

`qits-android` binds its code and refresh family to the qits-network-access peer the phone enrolled as (`peer_id`). A `PeerRevoked` event for that peer (durable listener `qits-idp-goservice.PeerRevoked`) revokes the family by the same path as `DELETE /idp/api/devices/{familyId}`, so the app's next refresh answers `invalid_grant`. `GET /idp/api/devices` shows each family's `clientId` and `peerId`.

## When the database cannot be read

A failed read is never a refusal: the answer is `500 {"error":"server_error","error_description":"internal server error"}`, and the cause is logged once (at debug when only the caller left). `401 invalid_client`, `404 not_found` and the other refusals mean that the credential was judged. A service client whose row is cached keeps signing in with its right secret without the database; any other secret is checked against a fresh read, and gets the 500 when that read fails.

A 500 from `/idp/token` spends nothing: the authorization code or refresh token is consumed in the transaction that reads the account and mints the access token, so the client repeats the request with the same one. (An answer lost after the commit is not covered: the repeated refresh token then counts as reused.) A login whose passkey signature counter could not be saved opens no session.

A failed revocation is a 500 too. A reused refresh token stays refused, and its next use revokes the family again. `POST /idp/api/auth/logout` tries every revocation and clears both cookies even when one fails; the session or the remembered browser may then still be alive.

## Claims of a commissioned token

A service client that commissions a client or token may state these claims: `project`, `workspace`, `branch`, `agent`, `agent_id`, `entity`, `repository`. Any other name answers 400 `invalid_request`. They are in the introspection answer and in every JWT minted from the credential, also after a token exchange. None of them gives a role: only the `contextKind` does.

`agent` marks a workspace agent, and services give rights by it. `agent_id` (qits-5274) is the full UUID of any agent, standing project agents included. It is for display and links only: no service may decide by it.

## Register tokens and qits-onboarding

`POST /idp/api/register-tokens` mints an invite (`{id, token, createdAt}`); `GET /idp/api/register-tokens/{id}` reads it back as `{id, createdAt, consumedAt, createdUserId}` (both null until a person registers with it; never the token or its hash; 404 for an unknown id). Both admit `qits:admin` and, on top of it, qits-onboarding's own service client: a `client_credentials` bearer whose `sub` is `<QITS_ENVIRONMENT>-<QITS_IDP_ONBOARDING_APPLICATION>` (default `qits-onboarding`, so `dev-qits-onboarding`), carrying `clients/<that id>`, for a live service client, with no `act` or `context_kind`. Any other client's bearer answers 403. A token minted that way records the client id as `minted_by`. The register page (`/idp/register?token=…`) prefills the token and drops it from the address bar.

## Cutover Proxy (`QITS_IDP_JAVA_ORIGIN`)

During the `qits-3710` migration, `internal/upstream` proxies requests for secrets/identities not yet present in `qits_idp_goservice` (signing keys, service clients, commissioned clients/tokens, sessions, remembered devices, users, register tokens, authorization codes, refresh tokens) to legacy Java `qits-idp` (`QITS_IDP_JAVA_ORIGIN`, default `http://<env>-qits-idp:8080`, set `off` to disable) and merges legacy JWKS keys into `/idp/jwks`.

## Development

```bash
sqlc generate && sqlc diff && sqlc vet
go run qits.wohlben.eu/qits-integrations-golib/openapigen generate   # after a change in docs/openapi.yml
go vet ./...
go test -race ./...
```
