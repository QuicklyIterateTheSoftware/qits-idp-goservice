# qits-idp-goservice

Go implementation of the qits platform identity provider (`qits-idp`), replacing the native Quarkus `qits-idp-service` (ticket `qits-3710`).

## Responsibilities

- OIDC discovery (`GET /idp/.well-known/openid-configuration`), JWKS (`GET /idp/jwks`), RS256 signing keys, `/idp/authorize` (PKCE S256 for the public clients below), and `/idp/token` (`client_credentials`, `authorization_code`, rotating `refresh_token`, RFC 8693 `token-exchange`).
- Service clients (`/idp/api/service-clients`), commissioned clients (`/idp/api/clients`), opaque `qits_tok_*` commissioned tokens (`/idp/api/tokens`, `/idp/api/tokens/introspect`), session introspection (`/idp/api/sessions/introspect`), and unclaimed service client GC (`/idp/api/gc/service-clients`).
- User accounts (`/idp/api/users`, `/idp/api/user-subjects`, `UserDeleted` eventstream publish, kept for good), invite/register tokens (`/idp/api/register-tokens`), which can also connect a device to the private network, passwords (`bcrypt:$2a$10$...`), WebAuthn passkeys (X.509 SPKI DER + COSE alg ID), opaque `qits-session` cookies (scoped to `qits.<domain>`), remembered devices (`__Host-qits-device`), and workstation refresh-token families.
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

**While phones move to the nodes (qits-5348)** a phone registers at the service of the nodes with the same id and key, by itself, and its old entry ends once it uses the nodes for good. The reason in `PeerRevoked` says which end it is:

| `reason` | What it means | The sign-in | The device at the nodes |
| --- | --- | --- | --- |
| `MOVED`, which only the clean-up after a move sets | the phone is at the nodes | stays, if the nodes have an active device with that id that belongs to the same person; else it ends | stays |
| anything else, or none | somebody removed the phone, and may not know that it moved | ends at once, whatever the nodes say | is removed: the one with that id, if its key is the same or it belongs to somebody who signed in on that phone |

- **The old entry ends by itself** (`connect.Mover`, every 2 minutes in each task). It ends as `MOVED`, never by a revoke, when all of this holds:
  - somebody is signed in on the phone with the qits app. So the entry of a computer never ends this way;
  - the nodes have an active device with the same id, key and owner, for 24 hours at least, and nobody else is signed in on the phone;
  - the phone was seen there within the last 5 minutes, and at least 3 times, 10 minutes or more apart, without a pause of 23 hours. **This does not prove that it never went back:** no service is told of that, and a phone that comes back to the nodes after days needs only 20 minutes there. That is accepted, as no phone gets an old entry any more and on 2026-12-29 one phone had one left. A phone that lost it too early stays signed in and reaches the platform through the nodes only. The times are kept in memory: after a restart of the idp they count from anew, and the end comes later;
  - the entrance for devices is on and its node is fit.

  While a service is silent or refuses, the entry stays, with one warning in the log until it works again.
- The listener asks nobody. What is left to do at the nodes goes into `idp_ended_peer`, and `connect.Follower` does it, at once and then every 30 s until it worked, each entry on its own. So nodes that are away hold up no other event and no other phone.
- A removed phone is looked for at the nodes for the life of an access token (`QITS_IDP_CLI_ACCESS_TOKEN_TTL_SECONDS`) and 5 minutes, at least 20 minutes: its last token outlives its sign-in, and it could register there with it.
- Each access token of the app has the claim `peer_id`, the id of its phone, also after a token exchange. The nodes and qits-network-access refuse to add any other device with it (403 `other-device`). No other token has the claim.
- **While the nodes give no answer**, a removed phone is signed out but can still be connected there, and a moved one stays signed in. The log has a warning for each every 30 s, and after an hour an error, the gauge `qits.idp.nodes.unsettled.overdue` and the rule `ended-device-unsettled`.
- A removed phone lets nobody else in. While its last access token lives, the idp refuses it new links and invitations (403 at `POST /idp/api/register-tokens` and `POST /idp/api/device-tokens`), as nobody is signed in on it any more. The open ones that were made on it (`idp_register_token.made_on`) end when the phone is removed, also if it was signed out before, with `revoked_by` `device:<id>`. A plain sign-out ends none of them. A device that joined with one before stays, and is in the list of devices.
- `DeviceRemoved` of the nodes (durable listener `qits-idp-goservice.DeviceRemoved`) ends the owner's sign-ins on that device, whatever the old network says. It does not touch the old entry: to get a lost phone off both, remove the old entry, or both.
- A platform can have no nodes, or ones from before the devices. Until they have answered for devices once, every failure means that they have none: no answer, any refusal, a page of a proxy. Only a 2xx that can be read or the refusal `unknown-device` counts as such an answer. If they refuse the idp when a device ended, the log has one warning for it, as the device may be there after all. The idp asks every 5 minutes until then and remembers it for good (`idp_nodes_have_devices`).
- A removal for an ended register token takes the age of a moved device from its old entry, for the nodes know only when it moved.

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

## Who commissions admin agents

The service client of qits-workspaces, `<QITS_ENVIRONMENT>-qits-workspaces-goservice`, has the field `commissionsAdminAgents` (qits-5597). Its own token (`client_credentials`) then has the role `qits:admin-agent-commissioner` beside `qits:system`.

- No route and no setting writes the field. The idp sets it when that client is created, and at each start, where it also takes it from every other client. So it is there on a new platform, and stays over a new secret and a client that was deleted and created again.
- The view of a service client shows it, left out when it is false. The log line `service client authenticated` has the roles of the client.
- No commissioned credential has the role, and a token exchange drops it.
- A service client without the role that commissions the kind `workspace-admin`, as a token or as a client, answers 403, and the log has a WARN with its name.
- What other service clients commissioned before that lives on. At its start the idp logs how many such tokens and clients there are, a WARN for each owner, or one line that there are none.
- The name is in `Config.AgentCommissionerClientID`. Whoever renames the application of qits-workspaces releases the idp with the new name first.

## Who may manage service clients

Whoever may rotate a service client's secret gets the new one, and with it all rights of that service. So `qits:system` alone is not enough for these routes (qits-5325):

| Route | Who, by default | Setting (comma list of client ids) |
| --- | --- | --- |
| `POST /idp/api/service-clients`, `POST …/{clientId}/secret`, `DELETE …/{clientId}` | `<QITS_ENVIRONMENT>-qits-deployments-goservice` (the deployer) and `<QITS_ENVIRONMENT>-qits-bootstrap` | `QITS_IDP_SERVICE_CLIENT_MANAGERS` |
| `POST /idp/api/gc/service-clients` | `<QITS_ENVIRONMENT>-qits-orchestrator-goservice` | `QITS_IDP_SERVICE_CLIENT_COLLECTORS` |

- Every other service client answers 403, also for its own client, and the log has a WARN with the caller and the client it asked for.
- A setting that is missing or names nobody counts as the default, so a slip does not lock out the deployer or the bootstrap.

## Admin agents

An admin agent (`qits:admin-agent`) may do what a person with `qits:admin` may (the owner, 2026-12-27; qits-5558): the invitations, device tokens for any user, the users and their subjects. Take no right from it without asking the owner.

- Only one whose credential qits-workspaces commissioned, and still has, counts. A token of the kind `workspace-admin` that another service client commissioned, before only qits-workspaces could, answers 403 here, and the log has a WARN with its owner.
- A JWT is checked against that credential for each request, so one that was made for an ended agent opens nothing.
- What it makes or revokes has `agent:<id>` as its maker, the id being the claim `agent_id`, or the subject of a token without one. The agent's end does not end its invitations and links: they end by themselves, or when an admin revokes them, or with the person it worked for.
- The token of an agent can name the person it works for: `userId` of `POST /idp/api/tokens` (qits-5568). It is no claim, is in no JWT, and gives no right. When that person is deleted, the agent's token ends in the same transaction, and its open invitations and links are revoked, also those of an agent that was removed before. A person who does not exist answers 409 `conflict`. A token without `userId` names nobody, and outlives everybody.
- It has no account, so what is a person's own stays closed to it: password, passkeys, sign-ins, devices, and the list of one's own device tokens. For a device token it has to name the user.
- The delivery desk (`qits:desk-admin`) is no admin agent. It reads the subjects of the users, and nothing else of this.

## Register tokens: the invitations

A register token registers one user, once, and that user is an admin (qits-5478).

| Route | Who | What |
| --- | --- | --- |
| `POST /idp/api/register-tokens` | an admin, an admin agent, the bootstrap's service client by Basic | mints one: `{id, token, createdAt, expiresAt}`. The body may state `{"ttl":"90m"}`, from 1m to 168h; without it the token lasts 24 hours. `"connect":true` makes one that also connects a device, see below |
| `GET /idp/api/register-tokens` | an admin, an admin agent, no service client | every token ever minted, newest first |
| `DELETE /idp/api/register-tokens/{id}` | as the list | takes back an open one; 409 when it is not open any more |
| `GET /idp/api/register-tokens/{id}` | as the mint | `{id, createdAt, consumedAt, createdUserId}` |

- No answer but the mint's has the token, and none has its hash.
- The state is derived: `USED`, `REVOKED`, `EXPIRED`, else `OPEN`. A registration locks the row and spends it in one transaction, so of several requests at once only one succeeds.
- A refused token gets one answer, whether it is unknown, used, expired or revoked: 401 `invalid_credentials`. Only the list tells which.
- Rows are never deleted: the list is the record of who let whom in. The name of the user a token made stays in it when that user is deleted.
- Every other service client answers 403, and the log has a WARN with the caller: with a token it could make itself an admin. The setting `QITS_IDP_REGISTER_TOKEN_MINTERS` (comma list of client ids, default `<QITS_ENVIRONMENT>-qits-bootstrap`) names those that may come by Basic; one that names nobody counts as the default.
- `minted_by` is the client id, `user:<id>`, `agent:<id>` for an admin agent, or `the server` (below).
- The last user with `qits:admin` cannot be deleted: 409 for every caller, as only an admin can invite the next one.
- A token of a person counts only while they have `qits:admin`, and one of their agent likewise. Deleting a user revokes their open tokens and those of their agents in the same transaction, and a registration asks again, so a lost role or a user deleted by an older release counts too.
- `user_id` is reserved at the mint, and the person who registers gets it as their id. A release before V0005 gives another one: for a spent token, `created_user_id` counts.
- Tokens from before migration V0005 end 7 days after it ran. The release before it knows no end and no revocation. While it still runs, or after a rollback, two checks in the table refuse to spend an ended token, and that registration answers 500. A token which that release mints lasts 7 days.

The register page (`/idp/register#token=…`) prefills the token and drops it from the address bar. What follows `#` never reaches a server.

## The first device, and the way back

Whoever has lost every device, and the first person of a new platform, need nothing but SSH to the server (qits-5482). On your own computer, run:

```sh
ssh -t -D 1080 root@node.wohlben.eu 'docker exec $(docker ps -q -f label=com.docker.swarm.service.name=dev-qits-idp-goservice | head -n1) /work/qits-idp-goservice connect-device && sleep 1h'
```

It prints a link, good for one hour and one device. Open it on the new device. The page connects that device and then makes a new account, an admin. Leave the command open until then; Ctrl-C ends it.

- **You can still sign in**, with a password or a passkey that is not lost: put `--user <username>` after `connect-device`. The link then connects a device of yours, and makes no account.
- **Your sign-in is lost too:** nobody can reset one. Make the new account, and delete the old one on the Users page. That also disconnects its devices.
- **The public address does not answer:** the output has a second link, to the idp's private page, and the command that opens it in a browser through this SSH connection (`-D 1080`). That browser keeps its profile, and a passkey made in it, in `~/qits-connect`: do not delete it. This needs the server itself to be in the private network, which a server of the platform is.
- **The page says that the entrance for devices is off or not ready:** without `--user`, put the token of the link into `https://idp.qits.<QITS_DOMAIN>/idp/register#token=<token>` in the browser of `-D 1080`. That makes the account without a device. An admin then opens the entrance with `qits devices entrance set --node <name>`, which needs the qits CLI on a computer in the private network, such as the server. After that a link connects a device again.
- **Another platform:** `node.<QITS_DOMAIN>` is its server, and the service is `<QITS_ENVIRONMENT>-qits-idp-goservice`. The report of qits-bootstrap prints the line filled in.
- **To take the link back,** revoke it in the list of the invitations, or let it end. Running the command again makes another link; the earlier one stays good until its own end.
- **Another user than `root`** works too, if they are allowed to use docker on the server.

`connect-device` writes one register token into the idp's database by the idp's own code and ends. It needs no service client and leaves no secret behind. It opens nothing new either: whoever can run it in the container has the password of that database. The list of the invitations has `the server` as its maker, and each running task writes a WARN, `a register token was made on the server`, within 15 seconds, or when it starts, if none ran then. The service opens the public path for it as for every other token, so the command waits up to 45 seconds until the page answers.

## Connecting a device with a register token

A register token of its own form (qits-5479) also connects one device to the private network: `qits_idp_<download key>~<secret>`. The package is `internal/connect`.

| Purpose | Made by | Connects | Registers | Ends |
| --- | --- | --- | --- | --- |
| `INVITATION`, with `"connect":true` | an admin or admin agent; a client of `QITS_IDP_REGISTER_TOKEN_MINTERS`; `connect-device` on the server | one device of the person who registers with it later: their id is reserved in it | yes | when used, revoked or expired |
| `DEVICE` | `POST /idp/api/device-tokens`: a person for themself, an admin, admin agent or such a client for any user; `connect-device --user` on the server | one device of that user | no | 15 minutes after the join, or when revoked or expired |

- A person lists and revokes the `DEVICE` tokens for themself at `/idp/api/device-tokens`. The admin's list has every token.
- A `DEVICE` token ends when the user it is for is deleted, and when the person who made it, or whose agent did, is. One that somebody made for another user counts only while its maker is an admin.
- A user has at most 5 open `DEVICE` tokens, whoever made them. The next one replaces the oldest that no device has used, so a link that was only shown blocks nobody. It is a 409 `conflict` when devices use all 5. Invitations are not counted and not replaced.
- The mint answers `privateUrl`, and with a public host `publicUrl` and `publicOpen`. It waits up to 15 s until the public page answers. If it does not, show the private link.
- The person opens the link. The page makes a WireGuard key pair, sends the public key, shows the config and sends the person on to register or to sign in. The private key never leaves the page.
- The qits app for Android takes the same link, scanned or pasted, and asks the redeem beside the page. The page offers the link for it, since a link connects one device only.
- After a final refusal the page offers nothing more of the link: no downloads, and no link for the app.

**The join** is `POST /connect/redeem` on the public host and `POST /idp/join/redeem` on the private one, with `{token, publicKey, name}`. It answers 201 with `connection` and `next`.

- The token belongs to the first device that asks and that the network can take. A refusal before that (`no-entrance`, a name) binds it to nobody, so another device or a reloaded page can use the link. After 20 of these refusals no new device can use the token any more: it gets `token-refused`, and the log says so once. Else its holder could try out the names of the person's devices. The same device gets the same answer until the token ends, so it keeps its key pair over a repeat. Another device gets 409 `used-by-another-device`.
- `name-taken`, `revoked` and `too-many-devices` are 409 too. 503 and 429 `try-again`: the token is still good.
- Everything that is wrong with a token is one 403 `token-refused`. So is a key that is somebody else's device; the log says which.
- 400 `no-entrance`: no device can connect, since the entrance of the nodes is off or its node is not fit. No device is made, and the token stays good for every device. The log has the reason. 400 `name-unused`: the person has a device of this name at the nodes that never connected. Both are a 400 because the qits app shows the message of no other status.
- Nothing of the database is held while the network is asked. The devices are behind the interface `connect.Network`.
- Both networks are behind it (`connect.Networks`). A new device goes to the nodes only; the constant `newDevicesAtNodes` in `internal/connect/network.go` changes that back by a release. A removal asks both, and is tried again until both did it.
- A person has a name once in both networks together, else 409 `name-taken`: a phone could not move to the nodes while another device has its name there. The same key is the same device. qits-network-access gets 5 seconds for that; when it is silent, the device connects all the same, with a WARN, so that its end blocks nobody. Then a name may be there twice.
- A device that this token connected through qits-network-access before the switch gets that connection again, not a second one, also while the entrance is off. While qits-network-access is silent it gets `try-again`. One that no network has any more was removed: `revoked`.
- **A platform that never had nodes with devices** connects new devices through qits-network-access, with a WARN for each: qits-bootstrap installs no nodes. The idp asks every 5 minutes, and before each join. Once the nodes answered, the table `idp_nodes_have_devices` keeps that for good, and new devices wait for the entrance: an admin opens it with `qits devices entrance set --node <name>` before the next device is connected.
- A qits app from before 2026.1228.120502 does not know the nodes. It connects nothing, and says to install the newest app and to ask for a new link. The device is made all the same, as such an app cannot be told from a new one: after the update the same link still works for 15 minutes. With a new link it gets `name-unused`, which says so, until that device is removed on the Network access page or the phone takes another name.

**The registration has to claim the device.** A stranger may have opened the link first, so a device that joined with an invitation becomes the person's only by their word.

- `POST /idp/api/auth/register-device` with `{token}` answers the device's `name` and `joinedAt`, or `{}`. The register page shows them and asks "Is this your device?".
- `keepDevice: true` in `POST /idp/api/auth/register` keeps it. `false` or nothing disconnects it by the clean-up, with a passkey as with a password. `qits users register` asks too, or takes `--keep-device`; a CLI from before qits-5479 sends nothing. Whoever loses their own device this way connects it again, with a `DEVICE` token and a new key pair.
- The release before qits-5479 never asks. While both run during a deployment, or after a rollback, a registration through the old one keeps no device either.

**The clean-up.** When a token ends and no user let its device in, the device is disconnected, a minute later at the earliest. A `DEVICE` token's join lets it in, and so does `keepDevice`. Each task looks every 30 s, and one that fails is tried again until it works. A device that was connected before it asked with the token stays: the token did not bring it.

**The public side** is the page, the redeem, and the allowlisted onboarding downloads (`/connect/apk`, `/connect/cli`, `/connect/cli/<platform>`) below `/connect`, and nothing else of the idp.

- The service holds a connection to the public ingress only while a token with a download key is open, and for 15 minutes after the last one, for running downloads. The key of a used invitation ends after 10 of them, while the ingress can still be told. The open token of somebody who lost `qits:admin` does not count. Each task asks the database every 15 s, so nothing has to be repaired after a crash.
- The ingress lets a request through only with a download key. The key in a token opens the page, the redeem, and the APK/CLI downloads. It is no secret and connects nobody by itself. The seed that signs the keys is in `idp_download_signing_key`.
- Onboarding downloads stream directly from `qits-artifacts` over internal TLS with `selfTokens` (`qits:system`), without buffering in memory, using a fixed in-code allowlist (APK `qits-landing-kotlinapp` and allowlisted CLI variants). The private connect page (`/idp/join/`) serves the same downloads at `/idp/join/apk`, `/idp/join/cli`, and `/idp/join/cli/<platform>` without touching the public host. Downloads use a dedicated concurrency semaphore (separate from redeem and sign-in), extend the HTTP write deadline, and send `Content-Disposition: attachment`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and `X-Content-Type-Options: nosniff`. When `qits-artifacts` is unreachable, joining still works and downloads answer `503`.
- Invitation mint responses (`POST /idp/api/register-tokens` with `connect: true`, `POST /idp/api/device-tokens`) and `qits-idp-goservice connect-device` include best-effort `cliDownloads` (`platform`, `version`, `sha256`); `/connect` never displays the CLI SHA-256.
- `.config/qits/endpoints.yml` declares the path to the deployer, with `on_demand`. Without that file the deployer names no public host, and there is no door: devices are connected on the private network only.
- When the database cannot be read, the door stays as it is for 5 minutes and then closes.
- A session that is still open 7 minutes after a token was last seen open is a fault: a WARN and the gauge `qits.idp.public.door.overdue`, on which `.config/qits/observability.yml` has a rule.
- No fault of the ingress, of qits-network-access, of the nodes or of the signing key touches the sign-in or the readiness.

| Setting | Default | What |
| --- | --- | --- |
| `QITS_PUBLIC_ENDPOINT_HOST`, `QITS_PUBLIC_ENDPOINT_PORT` | set by the deployer | the public host |
| `QITS_NETWORK_ACCESS_URL` | `https://network-access.qits.<QITS_DOMAIN>/network-access` | qits-network-access |
| `QITS_NODES_URL` | `https://nodes.<QITS_DOMAIN>/nodes` | the service of the nodes; for tests, a deployment sets nothing |
| `QITS_ARTIFACTS_URL` | `https://registry.qits.<QITS_DOMAIN>` (non-local) | `qits-artifacts` for onboarding APK/CLI downloads and CLI SHA-256 lookups |

## Development

```bash
sqlc generate && sqlc diff && sqlc vet
go run qits.wohlben.eu/qits-integrations-golib/openapigen generate   # after a change in docs/openapi.yml
go vet ./...
go test -race ./...
```
