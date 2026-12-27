# qits-idp-goservice

Go implementation of the qits platform identity provider (`qits-idp`), replacing the native Quarkus `qits-idp-service` (ticket `qits-3710`).

## Responsibilities

- OIDC discovery (`GET /idp/.well-known/openid-configuration`), JWKS (`GET /idp/jwks`), RS256 signing keys, `/idp/authorize` (PKCE S256 for the public clients below), and `/idp/token` (`client_credentials`, `authorization_code`, rotating `refresh_token`, RFC 8693 `token-exchange`).
- Service clients (`/idp/api/service-clients`), commissioned clients (`/idp/api/clients`), opaque `qits_tok_*` commissioned tokens (`/idp/api/tokens`, `/idp/api/tokens/introspect`), session introspection (`/idp/api/sessions/introspect`), and unclaimed service client GC (`/idp/api/gc/service-clients`).
- User accounts (`/idp/api/users`, `/idp/api/user-subjects`, `UserDeleted` eventstream publish, kept for good), invite/register tokens (`/idp/api/register-tokens`), passwords (`bcrypt:$2a$10$...`), WebAuthn passkeys (X.509 SPKI DER + COSE alg ID), opaque `qits-session` cookies (scoped to `qits.<domain>`), remembered devices (`__Host-qits-device`), and workstation refresh-token families.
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

`agent` marks a workspace agent, and services give rights by it. `agent_id` (qits-5274) is the full UUID of any agent, standing project agents included. It is for display and links. No service may decide by it, with one exception (qits-5427): for a `project-agent` token without a `project` claim, qits-projects decides by it which work items the agent holds, after it checked at qits-workspaces that the id is that of an active standing agent. qits-egress names an agent whose token has no `project` claim by it, in its log and when it looks for a grant to that one agent.

## Public endpoints of a service client

`PUT /idp/api/service-clients/{clientId}/public-endpoints` (qits-5263) states what the client's service may publish at the public ingress:

```json
{"host":"nodes.public.example.org","issuer":false,"paths":[{"path":"/join","access":"open","cookies":["state"]}]}
```

- The rules are those of the package `publicgrant` of qits-integrations-golib, and the host has to be `<project>.public.<QITS_DOMAIN>` (`localhost` without that setting). A broken rule or an unknown member answers 400. A body without paths (`{}`) clears the statement.
- Only the service clients in `QITS_IDP_PUBLIC_ENDPOINT_REGISTRARS` may write it, by Basic. It is a comma list; the default is the deployer's client, `<QITS_ENVIRONMENT>-qits-deployments-goservice`. Every other client answers 403, since a service could otherwise give itself a public path.
- The view of a service client shows it as `publicEndpoints`, left out when there is none.
- The client's own token (`client_credentials`) has it as the object claim `public_endpoints`. The claim cannot be commissioned, and no token exchange or introspection hands it on.
- The token of a client without a statement has no such claim: it has exactly the claims it had before.
- It is read from the database for each token, so another task's change counts at once. When the database does not answer within 2 s, the token states what this task read last. A stored value that no longer parses is left out, with an ERROR in the log; the token is issued.

## The project of a service client

`PUT /idp/api/service-clients/{clientId}/service-project` with `{"project":"qits"}` (qits-5401) states which project the client's service belongs to, by its slug. The client's own token (`client_credentials`) then has the claim `service_project`, and services may decide by it: nodes-control allows the host directories below `/srv/<project>`.

- Only the service clients in `QITS_IDP_SERVICE_PROJECT_REGISTRARS` may write it, by Basic. It is a comma list; the default is the deployer's client. Every other client answers 403, `qits:system` or not, since a service could otherwise claim the project of another one.
- What is no slug, a project's id included, answers 400.
- It is not the claim `project`, which says where the caller may act and is `*` for every service client. `service_project` gives no right by itself.
- It cannot be commissioned, and no token exchange or introspection hands it on. A client whose project is not known has no such claim.
- It is shown as `serviceProject` and read for each token, both as the public endpoints are.

## Who may manage service clients

Whoever may rotate a service client's secret gets the new one, and with it all rights of that service. So `qits:system` alone is not enough for these routes (qits-5325):

| Route | Who, by default | Setting (comma list of client ids) |
| --- | --- | --- |
| `POST /idp/api/service-clients`, `POST …/{clientId}/secret`, `DELETE …/{clientId}` | `<QITS_ENVIRONMENT>-qits-deployments-goservice` (the deployer) and `<QITS_ENVIRONMENT>-qits-bootstrap` | `QITS_IDP_SERVICE_CLIENT_MANAGERS` |
| `POST /idp/api/gc/service-clients` | `<QITS_ENVIRONMENT>-qits-orchestrator-goservice` | `QITS_IDP_SERVICE_CLIENT_COLLECTORS` |

- Every other service client answers 403, also for its own client, and the log has a WARN with the caller and the client it asked for.
- A setting that is missing or names nobody counts as the default, so a slip does not lock out the deployer or the bootstrap.

## Register tokens: the invitations

A register token registers one user, once, and that user is an admin (qits-5478).

| Route | Who | What |
| --- | --- | --- |
| `POST /idp/api/register-tokens` | an admin, the bootstrap's service client by Basic, qits-onboarding | mints one: `{id, token, createdAt, expiresAt}`. The body may state `{"ttl":"90m"}`, from 1m to 168h; without it the token lasts 24 hours |
| `GET /idp/api/register-tokens` | an admin, no service client | every token ever minted, newest first |
| `DELETE /idp/api/register-tokens/{id}` | as the list | takes back an open one; 409 when it is not open any more |
| `GET /idp/api/register-tokens/{id}` | as the mint | `{id, createdAt, consumedAt, createdUserId}`, for qits-onboarding |

- No answer but the mint's has the token, and none has its hash.
- The state is derived: `USED`, `REVOKED`, `EXPIRED`, else `OPEN`. A registration locks the row and spends it in one transaction, so of several requests at once only one succeeds.
- A refused token gets one answer, whether it is unknown, used, expired or revoked: 401 `invalid_credentials`. Only the list tells which.
- Rows are never deleted: the list is the record of who let whom in. The name of the user a token made stays in it when that user is deleted.
- Every other service client answers 403, and the log has a WARN with the caller: with a token it could make itself an admin. The setting `QITS_IDP_REGISTER_TOKEN_MINTERS` (comma list of client ids, default `<QITS_ENVIRONMENT>-qits-bootstrap`) names those that may come by Basic; one that names nobody counts as the default.
- `minted_by` is the client id, or `user:<id>`.
- A token of a person counts only while they have `qits:admin`. Deleting a user revokes their open tokens in the same transaction, and a registration asks again, so a lost role or a user deleted by an older release counts too.
- `user_id` is reserved at the mint, and the person who registers gets it as their id. A release before V0005 gives another one: for a spent token, `created_user_id` counts.
- Tokens from before migration V0005 end 7 days after it ran. The release before it knows no end and no revocation. While it still runs, or after a rollback, two checks in the table refuse to spend an ended token, and that registration answers 500. A token which that release mints lasts 7 days.

qits-onboarding mints with its own service client: a `client_credentials` bearer whose `sub` is `<QITS_ENVIRONMENT>-<QITS_IDP_ONBOARDING_APPLICATION>` (default `qits-onboarding`, so `dev-qits-onboarding`), carrying `clients/<that id>`, for a live service client, with no `act` or `context_kind`. Any other client's bearer answers 403.

The register page (`/idp/register?token=…`) prefills the token and drops it from the address bar.

## Development

```bash
sqlc generate && sqlc diff && sqlc vet
go run qits.wohlben.eu/qits-integrations-golib/openapigen generate   # after a change in docs/openapi.yml
go vet ./...
go test -race ./...
```
