# qits-idp-goservice

Go service replacing native Quarkus `qits-idp-service` (ticket `qits-3710`).

## Invariants

- **Database**: Owns its own Postgres database (`qits_idp_goservice`) with 4-digit migrations (`migrations/V0001__init.sql`) and `sqlc` on `pgx/v5`. Never reuse the Java Flyway table directly.
- **Cryptographic wire & DB compatibility**:
  - Signing keys: RSA PKCS#8 PEM (`PRIVATE KEY`) and X.509 SPKI PEM (`PUBLIC KEY`), RS256.
  - Passwords: `bcrypt:$2a$10$...` (cost 10).
  - Secrets/tokens/codes/sessions: `sha-256:<unpadded base64url SHA-256>`.
  - WebAuthn credentials: `credential_id` unpadded base64url, `public_key` X.509 SPKI DER bytes, `public_key_algorithm` signed COSE algorithm ID (`-7`, `-257`, `-8`, `-35`, `-36`).
- **Self-issued outbound tokens**: Uses an in-process `TokenSource` (`domain.NewSelfTokenSource`) for telemetry, `tlscert`, and `eventstream` so there is no loopback HTTP self-call and no self-pact.
- **Anonymous surface readiness**: `/idp/q/health/ready` performs real anonymous loopback GETs to `/idp/.well-known/openid-configuration` and `/idp/jwks`; both must answer 200.
- **Protocol-prefix isolation**: `/idp/api`, `/idp/q`, `/idp/.well-known`, `/idp/token`, `/idp/jwks`, `/idp/authorize`, and `/idp/join` never fall back to `index.html`.
- **The API is generated** (`qits-4859`): `docs/openapi.yml` is the source, `internal/apigen` its types and routes, made by `openapigen generate` (README) and committed with it. `internal/httpapi/gate.go` says who may call each operation and writes every 401 and 403. The protocols (discovery, JWKS, `/idp/token`, `/idp/authorize`, WebAuthn) and what sets cookies are marked `x-qits-raw` and stay hand-written.
- **A failed read is no verdict** (`qits-5114`): what judges a credential, session or token returns an `error` beside its answer, and only `pgx.ErrNoRows` means "there is none". Never answer 401, 403 or 404, and never delete or grant anything, on another error: pass it to `Handler.writeError` or `refuse`, which answer the 500 and log its cause.
- **Public endpoints are read at mint** (`qits-5263`): `ServiceClients.byID` may be older than what another task wrote, so `TokenService.ForClient` reads a service client's statement from Postgres, for at most 2 s, and takes the cached one only when that fails. `Authenticate` with a cached, right secret still needs no database. The claim `public_endpoints` stays out of `GrantableClaimNames` and `ExchangedClaimNames`: only a service's own token may carry it.
- **`service_project` is a service's own** (`qits-5401`): read at mint beside the public endpoints, and as they are, in neither claim list. Only the deployer writes it; never let another caller state it.
- **What spends a credential commits last** (`qits-5115`): `ExchangeCode` and `Refresh` read the account and sign the access token inside their transaction, before the first write, so a failure leaves the code or refresh token usable. While it holds the row lock, that code takes no second pool connection and waits for nothing but the database. A failed revocation is an error, never ignored.
- **A register token is judged in the transaction that spends it** (`qits-5478`): `Registrations.WithToken` locks the row first and reads the clock after the wait. `CheckOpen` before a passkey ceremony decides nothing. Every refusal is `errRegisterToken`: never say why.
- **What an agent makes counts only while its person does** (`qits-5568`): every mint for an admin agent goes through `RegisterTokens.For(caller.agentsPerson)`, and every statement that asks whether the maker is an admin asks it of `minted_for` too. `Users.Delete` runs `LockAdmins` first: the last admin stays, also when two delete each other.
- **The internet reaches `connect.Site.Public` and nothing else** (`qits-5479`): the page and the redeem. `internal/connect` never imports `internal/httpapi`, only `door.go` uses `publicclaim`, and the handler is a switch, not a mux. A new public path needs a change there, in `.config/qits/endpoints.yml` and a person's approval. The door follows the database: never open it from anything else.
- **A device joined by an invitation is a stranger's until the person says it is theirs** (`qits-5479`): only `keepDevice` with a registration keeps it. Never take it over silently.
- **A join is judged by the database alone** (`qits-5479`): the statements in `join.sql` use its clock, so that all tasks agree. No transaction and no connection is held while the network is asked. Every refusal of a token is `refusedToken`: never say why.
- **A device that ends is signed out, unless the reason is `MOVED`** (`qits-5348`): an unknown reason or none is a removal. The listener of `PeerRevoked` asks no other service, since a failure there holds up every later event; `connect.Follower` does what the nodes are needed for.
- **`connect-device` is the only way back** (`qits-5482`, `connect_device.go`): it mints through `domain.RegisterTokens` as everybody does, with the maker `domain.MintedOnServer`, and prints the link to its own output. Never log the token. `connect.ServerWatch` puts each such token into the service's log. The closing report of qits-bootstrap-gocli prints the same line as the README: change both.
- **Contracts**: Verify with `go test -race ./internal/contracts` (OpenAPI, all deployed consumer pacts for `qits-idp-service`, the golden masters, the events they publish, own pacts for `qits-certificates-service` and `qits-events-service`, call guard, entity diagram, entity exposure).
