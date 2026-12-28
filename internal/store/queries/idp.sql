-- Signing keys
-- name: ListSigningKeys :many
SELECT kid, algorithm, status, private_key_pem, public_key_pem, created_at, retired_at
FROM idp_signing_key
ORDER BY created_at DESC, kid DESC;

-- name: InsertSigningKey :exec
INSERT INTO idp_signing_key (kid, algorithm, status, private_key_pem, public_key_pem, created_at, retired_at)
VALUES ($1, $2, $3, $4, $5, $6, $7);

-- name: RetireSigningKey :exec
UPDATE idp_signing_key
SET status = 'RETIRED', retired_at = $2
WHERE kid = $1;

-- name: DeleteAllSigningKeys :exec
DELETE FROM idp_signing_key;

-- Service clients
-- name: ListServiceClients :many
SELECT client_id, secret_hash, previous_secret_hash, previous_valid_until, created_by, created_at, rotated_at, public_endpoints, service_project, commissions_admin_agents
FROM idp_service_client
ORDER BY created_at ASC, client_id ASC;

-- name: GetServiceClient :one
SELECT client_id, secret_hash, previous_secret_hash, previous_valid_until, created_by, created_at, rotated_at, public_endpoints, service_project, commissions_admin_agents
FROM idp_service_client
WHERE client_id = $1;

-- name: InsertServiceClient :one
INSERT INTO idp_service_client (client_id, secret_hash, previous_secret_hash, previous_valid_until, created_by, created_at, rotated_at, commissions_admin_agents)
VALUES ($1, $2, NULL, NULL, $3, $4, NULL, $5)
RETURNING client_id, secret_hash, previous_secret_hash, previous_valid_until, created_by, created_at, rotated_at, public_endpoints, service_project, commissions_admin_agents;

-- name: InsertServiceClientDoNothing :exec
INSERT INTO idp_service_client (client_id, secret_hash, previous_secret_hash, previous_valid_until, created_by, created_at, rotated_at)
VALUES ($1, $2, NULL, NULL, $3, $4, NULL)
ON CONFLICT (client_id) DO NOTHING;

-- name: RotateServiceClientSecret :one
UPDATE idp_service_client
SET previous_secret_hash = secret_hash,
    previous_valid_until = $2,
    secret_hash = $3,
    rotated_at = $4
WHERE client_id = $1
RETURNING client_id, secret_hash, previous_secret_hash, previous_valid_until, created_by, created_at, rotated_at, public_endpoints, service_project, commissions_admin_agents;

-- What a token states is read alone: a whole row read here could put an older secret into the cache.
-- name: GetServiceClientStatement :one
SELECT public_endpoints, service_project FROM idp_service_client WHERE client_id = $1;

-- No row: there is no such client, or it states the same already.
-- name: UpdateServiceClientPublicEndpoints :one
UPDATE idp_service_client
SET public_endpoints = sqlc.narg(public_endpoints)
WHERE client_id = sqlc.arg(client_id)
  AND public_endpoints IS DISTINCT FROM sqlc.narg(public_endpoints)
RETURNING client_id, secret_hash, previous_secret_hash, previous_valid_until, created_by, created_at, rotated_at, public_endpoints, service_project, commissions_admin_agents;

-- No row: there is no such client, or it belongs to that project already.
-- name: UpdateServiceClientProject :one
UPDATE idp_service_client
SET service_project = sqlc.arg(service_project)::varchar
WHERE client_id = sqlc.arg(client_id)
  AND service_project IS DISTINCT FROM sqlc.arg(service_project)::varchar
RETURNING client_id, secret_hash, previous_secret_hash, previous_valid_until, created_by, created_at, rotated_at, public_endpoints, service_project, commissions_admin_agents;

-- One client commissions admin agents, and no other. It answers the rows that were wrong.
-- name: SetAdminAgentCommissioner :many
UPDATE idp_service_client
SET commissions_admin_agents = (client_id = sqlc.arg(client_id))
WHERE commissions_admin_agents <> (client_id = sqlc.arg(client_id))
RETURNING client_id, commissions_admin_agents;

-- name: DeleteServiceClient :execrows
DELETE FROM idp_service_client WHERE client_id = $1;

-- Seed & adoption markers
-- name: HasSeedMarker :one
SELECT EXISTS(SELECT 1 FROM idp_seed WHERE id = 1);

-- name: InsertSeedMarker :exec
INSERT INTO idp_seed (id, client_id, seeded_at) VALUES (1, $1, $2) ON CONFLICT (id) DO NOTHING;

-- name: HasAdoptionMarker :one
SELECT EXISTS(SELECT 1 FROM idp_adoption WHERE id = 1);

-- name: InsertAdoptionMarker :exec
INSERT INTO idp_adoption (id, adopted_at) VALUES (1, $1) ON CONFLICT (id) DO NOTHING;

-- Commissioned clients
-- name: GetCommissionedClient :one
SELECT client_id, secret_hash, owner, context_kind, context_id, claims, git_refs, created_at
FROM idp_client
WHERE client_id = $1;

-- name: ListCommissionedClientsByOwner :many
SELECT client_id, secret_hash, owner, context_kind, context_id, claims, git_refs, created_at
FROM idp_client
WHERE owner = $1
ORDER BY created_at ASC, client_id ASC;

-- name: InsertCommissionedClient :one
INSERT INTO idp_client (client_id, secret_hash, owner, context_kind, context_id, claims, git_refs, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
RETURNING client_id, secret_hash, owner, context_kind, context_id, claims, git_refs, created_at;

-- name: UpdateCommissionedClientGitRefs :one
UPDATE idp_client
SET git_refs = $3
WHERE client_id = $1 AND owner = $2
RETURNING client_id, secret_hash, owner, context_kind, context_id, claims, git_refs, created_at;

-- name: DeleteCommissionedClient :execrows
DELETE FROM idp_client WHERE client_id = $1;

-- Commissioned tokens
-- name: GetCommissionedTokenByHash :one
SELECT id, subject, token_hash, owner, context_kind, context_id, claims, git_refs, created_at, expires_at, user_id
FROM idp_token
WHERE token_hash = $1;

-- name: GetCommissionedTokenByID :one
SELECT id, subject, token_hash, owner, context_kind, context_id, claims, git_refs, created_at, expires_at, user_id
FROM idp_token
WHERE id = $1;

-- name: GetCommissionedTokenBySubject :one
SELECT id, subject, token_hash, owner, context_kind, context_id, claims, git_refs, created_at, expires_at, user_id
FROM idp_token
WHERE subject = $1;

-- name: GetCommissionedTokenBySubjectForUpdate :one
SELECT id, subject, token_hash, owner, context_kind, context_id, claims, git_refs, created_at, expires_at, user_id
FROM idp_token
WHERE subject = $1
FOR UPDATE;

-- name: ListCommissionedTokensByOwner :many
SELECT id, subject, token_hash, owner, context_kind, context_id, claims, git_refs, created_at, expires_at, user_id
FROM idp_token
WHERE owner = $1
ORDER BY created_at ASC, id ASC;

-- name: InsertCommissionedToken :one
INSERT INTO idp_token (id, subject, token_hash, owner, context_kind, context_id, claims, git_refs, created_at, expires_at, user_id)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
RETURNING id, subject, token_hash, owner, context_kind, context_id, claims, git_refs, created_at, expires_at, user_id;

-- name: RotateCommissionedToken :one
UPDATE idp_token
SET owner = $2,
    token_hash = $3,
    claims = $4,
    git_refs = $5,
    created_at = $6,
    expires_at = $7,
    user_id = $8
WHERE id = $1
RETURNING id, subject, token_hash, owner, context_kind, context_id, claims, git_refs, created_at, expires_at, user_id;

-- name: UpdateCommissionedTokenGitRefs :one
UPDATE idp_token
SET git_refs = $3
WHERE id = $1 AND owner = $2
RETURNING id, subject, token_hash, owner, context_kind, context_id, claims, git_refs, created_at, expires_at, user_id;

-- name: DeleteCommissionedToken :execrows
DELETE FROM idp_token WHERE id = $1;

-- A token whose owner is gone opens nothing; a client still does.
-- name: CountAdminAgentsOfOthers :many
SELECT a.owner, count(*) FILTER (WHERE a.token) AS tokens, count(*) FILTER (WHERE NOT a.token) AS clients
FROM (SELECT t.owner, true AS token
      FROM idp_token t
      WHERE t.context_kind = 'workspace-admin'
        AND (t.expires_at IS NULL OR t.expires_at > sqlc.arg(now)::timestamptz)
        AND EXISTS (SELECT 1 FROM idp_service_client s WHERE s.client_id = t.owner)
      UNION ALL
      SELECT c.owner, false FROM idp_client c WHERE c.context_kind = 'workspace-admin') a
WHERE a.owner <> sqlc.arg(commissioner)::text
GROUP BY a.owner
ORDER BY a.owner;

-- Users & roles
-- name: GetUserByID :one
SELECT id, username, password_hash, created_at
FROM idp_user
WHERE id = $1;

-- name: GetUserByIDForUpdate :one
SELECT id, username, password_hash, created_at
FROM idp_user
WHERE id = $1
FOR UPDATE;

-- name: GetUserByUsername :one
SELECT id, username, password_hash, created_at
FROM idp_user
WHERE username = $1;

-- name: ListUsers :many
SELECT id, username, password_hash, created_at
FROM idp_user;

-- name: InsertUser :one
INSERT INTO idp_user (id, username, password_hash, created_at)
VALUES ($1, $2, $3, $4)
RETURNING id, username, password_hash, created_at;

-- name: UpdateUserPassword :execrows
UPDATE idp_user SET password_hash = $2 WHERE id = $1;

-- name: DeleteUser :execrows
DELETE FROM idp_user WHERE id = $1;

-- name: ListUserRoles :many
SELECT role FROM idp_user_role WHERE user_id = $1;

-- name: ListAllUserRoles :many
SELECT user_id, role FROM idp_user_role;

-- name: InsertUserRole :exec
INSERT INTO idp_user_role (user_id, role, created_at)
VALUES ($1, $2, $3)
ON CONFLICT (user_id, role) DO NOTHING;

-- LockAdmins makes two deletions of admins wait for each other: the second then
-- no longer sees the admin whom the first deleted.
-- name: LockAdmins :many
SELECT user_id FROM idp_user_role WHERE role = 'qits:admin' ORDER BY user_id FOR UPDATE;

-- name: DeleteUserRoles :exec
DELETE FROM idp_user_role WHERE user_id = $1;

-- Register tokens
-- name: InsertRegisterToken :one
INSERT INTO idp_register_token (id, token_hash, minted_by, created_at, expires_at, minted_for)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING id, created_at, expires_at;

-- name: GetRegisterTokenByID :one
SELECT id, created_at, expires_at, consumed_at, revoked_at, created_user_id
FROM idp_register_token
WHERE id = $1;

-- The token of a person counts only while they are an admin: else a removed
-- admin comes back with one they made before. So does the token of an agent
-- count for the person it worked for (minted_for), if it names one.
-- name: OpenRegisterTokenExists :one
SELECT EXISTS (
    SELECT 1 FROM idp_register_token t
    WHERE t.token_hash = $1 AND t.purpose = 'INVITATION' AND t.consumed_at IS NULL AND t.revoked_at IS NULL AND t.expires_at > sqlc.arg(now)
      AND (t.minted_by NOT LIKE 'user:%' OR EXISTS (
          SELECT 1 FROM idp_user_role r WHERE t.minted_by = 'user:' || r.user_id::text AND r.role = 'qits:admin'))
      AND (t.minted_for IS NULL OR EXISTS (
          SELECT 1 FROM idp_user_role r WHERE r.user_id = t.minted_for AND r.role = 'qits:admin'))
);

-- LockRegisterToken holds the row, open or not, so that whoever waits for it
-- judges it by a time after the wait.
-- name: LockRegisterToken :one
SELECT id, user_id, expires_at, consumed_at, revoked_at
FROM idp_register_token
WHERE token_hash = $1 AND purpose = 'INVITATION'
FOR UPDATE;

-- ConsumeRegisterToken asks again whether the maker is an admin, like
-- OpenRegisterTokenExists: this is where it is decided.
-- name: ConsumeRegisterToken :execrows
UPDATE idp_register_token t
SET consumed_at = sqlc.arg(now), created_user_id = $2, created_username = $3,
    device_kept = sqlc.arg(keep_device)::boolean AND t.joined_at IS NOT NULL
WHERE t.id = $1 AND t.consumed_at IS NULL AND t.revoked_at IS NULL AND t.expires_at > sqlc.arg(now)
  AND (t.minted_by NOT LIKE 'user:%' OR EXISTS (
      SELECT 1 FROM idp_user_role r WHERE t.minted_by = 'user:' || r.user_id::text AND r.role = 'qits:admin'))
  AND (t.minted_for IS NULL OR EXISTS (
      SELECT 1 FROM idp_user_role r WHERE r.user_id = t.minted_for AND r.role = 'qits:admin'));

-- name: RevokeRegisterToken :execrows
UPDATE idp_register_token
SET revoked_at = sqlc.arg(now), revoked_by = sqlc.arg(revoked_by)
WHERE id = $1 AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at > sqlc.arg(now);

-- RevokeRegisterTokensOfMaker revokes what a user made, and what their agents did.
-- name: RevokeRegisterTokensOfMaker :exec
UPDATE idp_register_token
SET revoked_at = sqlc.arg(now), revoked_by = sqlc.arg(revoked_by)
WHERE (minted_by = 'user:' || sqlc.arg(user_id)::uuid::text OR minted_for = sqlc.arg(user_id)::uuid)
  AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at > sqlc.arg(now);

-- ListRegisterTokens never reads the hash. minted_by and revoked_by are a
-- client's id or user:<uuid>; the names are those of users who still exist.
-- name: ListRegisterTokens :many
SELECT t.id, t.minted_by, t.created_at, t.expires_at, t.consumed_at, t.revoked_at, t.revoked_by,
       t.created_user_id, t.created_username,
       t.purpose, t.user_id, holder.username AS user_username, t.device_name, t.joined_at,
       made.username AS made_username, minter.username AS minted_by_username, revoker.username AS revoked_by_username
FROM idp_register_token t
LEFT JOIN idp_user holder ON holder.id = t.user_id
LEFT JOIN idp_user made ON made.id = t.created_user_id
LEFT JOIN idp_user minter ON t.minted_by = 'user:' || minter.id::text
LEFT JOIN idp_user revoker ON t.revoked_by = 'user:' || revoker.id::text
ORDER BY t.created_at DESC, t.id DESC;

-- The name stays in the record; the release before qits-5478 did not write it.
-- name: DetachRegisterTokensForUser :exec
UPDATE idp_register_token t
SET created_user_id = NULL,
    created_username = coalesce(t.created_username, (SELECT u.username FROM idp_user u WHERE u.id = $1))
WHERE t.created_user_id = $1;

-- WebAuthn credentials
-- name: GetWebAuthnCredential :one
SELECT credential_id, user_id, aaguid, public_key, public_key_algorithm, counter, created_at
FROM idp_webauthn_credential
WHERE credential_id = $1;

-- name: ListWebAuthnCredentialsByUser :many
SELECT credential_id, user_id, aaguid, public_key, public_key_algorithm, counter, created_at
FROM idp_webauthn_credential
WHERE user_id = $1
ORDER BY created_at ASC, credential_id ASC;

-- name: CountWebAuthnCredentialsByUser :one
SELECT count(*) FROM idp_webauthn_credential WHERE user_id = $1;

-- name: InsertWebAuthnCredential :exec
INSERT INTO idp_webauthn_credential (credential_id, user_id, aaguid, public_key, public_key_algorithm, counter, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7);

-- name: UpdateWebAuthnCredentialCounter :exec
UPDATE idp_webauthn_credential SET counter = $2 WHERE credential_id = $1;

-- name: DeleteWebAuthnCredential :execrows
DELETE FROM idp_webauthn_credential WHERE credential_id = $1 AND user_id = $2;

-- name: DeleteWebAuthnCredentialsByUser :exec
DELETE FROM idp_webauthn_credential WHERE user_id = $1;

-- Sessions
-- name: InsertSession :one
INSERT INTO idp_session (id, token_hash, user_id, created_at, expires_at, revoked_at, device_id)
VALUES ($1, $2, $3, $4, $5, NULL, $6)
RETURNING id, token_hash, user_id, created_at, expires_at, revoked_at, device_id;

-- name: GetSessionByHash :one
SELECT id, token_hash, user_id, created_at, expires_at, revoked_at, device_id
FROM idp_session
WHERE token_hash = $1;

-- name: RevokeSession :exec
UPDATE idp_session SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL;

-- name: RevokeSessionsByDevice :exec
UPDATE idp_session SET revoked_at = $2 WHERE device_id = $1 AND revoked_at IS NULL;

-- name: DeleteSessionsByUser :exec
DELETE FROM idp_session WHERE user_id = $1;

-- Remembered devices & secrets
-- name: InsertDevice :one
INSERT INTO idp_device (id, user_id, label, created_at, last_used_at, expires_at, absolute_expires_at, revoked_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, NULL)
RETURNING id, user_id, label, created_at, last_used_at, expires_at, absolute_expires_at, revoked_at;

-- name: GetDeviceForUpdate :one
SELECT id, user_id, label, created_at, last_used_at, expires_at, absolute_expires_at, revoked_at
FROM idp_device
WHERE id = $1
FOR UPDATE;

-- name: ListLiveDevicesByUser :many
SELECT id, user_id, label, created_at, last_used_at, expires_at, absolute_expires_at, revoked_at
FROM idp_device
WHERE user_id = $1
  AND revoked_at IS NULL
  AND expires_at > $2
  AND absolute_expires_at > $2
ORDER BY last_used_at DESC, id DESC;

-- name: TouchDevice :exec
UPDATE idp_device SET last_used_at = $2, expires_at = $3 WHERE id = $1;

-- name: RevokeDevice :exec
UPDATE idp_device SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL;

-- name: DeleteDevicesByUser :exec
DELETE FROM idp_device WHERE user_id = $1;

-- name: InsertDeviceSecret :exec
INSERT INTO idp_device_secret (token_hash, device_id, created_at, superseded_at)
VALUES ($1, $2, $3, NULL);

-- name: GetDeviceSecret :one
SELECT token_hash, device_id, created_at, superseded_at
FROM idp_device_secret
WHERE token_hash = $1;

-- name: SupersedeDeviceSecret :exec
UPDATE idp_device_secret SET superseded_at = $2 WHERE token_hash = $1;

-- Authorization codes
-- name: InsertAuthorizationCode :exec
INSERT INTO idp_authorization_code (id, code_hash, client_id, user_id, redirect_uri, code_challenge, created_at, expires_at, consumed_at, peer_id)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULL, $9);

-- name: GetAuthorizationCodeByHashForUpdate :one
SELECT id, code_hash, client_id, user_id, redirect_uri, code_challenge, created_at, expires_at, consumed_at, peer_id
FROM idp_authorization_code
WHERE code_hash = $1
FOR UPDATE;

-- name: ConsumeAuthorizationCode :exec
UPDATE idp_authorization_code SET consumed_at = $2 WHERE id = $1;

-- EndCodesOnPhone waits for a sign-in under way on the phone, whose first
-- refresh token the next statement then sees, and lets no other code make one.
-- name: EndCodesOnPhone :exec
UPDATE idp_authorization_code SET consumed_at = sqlc.arg(now)
WHERE user_id = sqlc.arg(user_id) AND peer_id = sqlc.arg(peer_id)::uuid AND consumed_at IS NULL;

-- name: DeleteAuthorizationCodesByUser :exec
DELETE FROM idp_authorization_code WHERE user_id = $1;

-- Workstation / public-client refresh tokens
-- name: InsertRefreshToken :exec
INSERT INTO idp_workstation_refresh_token (id, family_id, client_id, token_hash, user_id, created_at, expires_at, used_at, revoked_at, absolute_expires_at, peer_id)
VALUES ($1, $2, $3, $4, $5, $6, $7, NULL, NULL, $8, $9);

-- name: GetRefreshTokenByHashForUpdate :one
SELECT id, family_id, client_id, token_hash, user_id, created_at, expires_at, used_at, revoked_at, absolute_expires_at, peer_id
FROM idp_workstation_refresh_token
WHERE token_hash = $1
FOR UPDATE;

-- name: MarkRefreshTokenUsed :exec
UPDATE idp_workstation_refresh_token SET used_at = $2 WHERE id = $1;

-- RevokeRefreshTokenFamily waits for a refresh under way and then does not see
-- the token it made. So it is repeated until it changes no row: a refresh holds
-- the row it spends until it commits, so then none is under way.
-- name: RevokeRefreshTokenFamily :execrows
UPDATE idp_workstation_refresh_token
SET revoked_at = $2
WHERE family_id = $1 AND revoked_at IS NULL;

-- name: ListRefreshTokensByUser :many
SELECT id, family_id, client_id, token_hash, user_id, created_at, expires_at, used_at, revoked_at, absolute_expires_at, peer_id
FROM idp_workstation_refresh_token
WHERE user_id = $1;

-- name: ListRefreshTokensByFamilyAndUser :many
SELECT id, family_id, client_id, token_hash, user_id, created_at, expires_at, used_at, revoked_at, absolute_expires_at, peer_id
FROM idp_workstation_refresh_token
WHERE family_id = $1 AND user_id = $2;

-- name: ListRefreshFamiliesByPeer :many
SELECT DISTINCT family_id, user_id
FROM idp_workstation_refresh_token
WHERE peer_id = $1 AND revoked_at IS NULL;

-- DeleteRefreshTokensByUser is repeated, as RevokeRefreshTokenFamily.
-- name: DeleteRefreshTokensByUser :execrows
DELETE FROM idp_workstation_refresh_token WHERE user_id = $1;
