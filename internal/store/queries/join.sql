-- Tokens that connect a device (qits-5479). A token has ended at
-- LEAST(expires_at, revoked_at, consumed_at): LEAST skips a NULL.
--
-- Time is the database's here, so that every task judges by the same clock.
-- clock_timestamp() and not now(): a statement that waited for a row judges it
-- by the time after the wait.

-- name: InsertDownloadSigningKeyIfAbsent :exec
INSERT INTO idp_download_signing_key (id, seed, created_at)
VALUES (1, $1, now())
ON CONFLICT (id) DO NOTHING;

-- name: GetDownloadSigningKey :one
SELECT seed FROM idp_download_signing_key WHERE id = 1;

-- name: InsertConnectingInvitation :exec
INSERT INTO idp_register_token (id, token_hash, minted_by, created_at, expires_at, key_id, key_until)
VALUES ($1, $2, $3, $4, $5, $6, $5);

-- InsertDeviceToken mints for a user who exists. The lock makes a deletion of
-- the user wait, and that deletion then ends the token.
-- name: InsertDeviceToken :execrows
INSERT INTO idp_register_token (id, token_hash, minted_by, created_at, expires_at, key_id, key_until, purpose, user_id)
SELECT $1, $2, $3, $4, $5, $6, $5, 'DEVICE', u.id
FROM (SELECT id FROM idp_user WHERE idp_user.id = sqlc.arg(user_id) FOR KEY SHARE) u;

-- name: RevokeDeviceTokensOfUser :exec
UPDATE idp_register_token
SET revoked_at = sqlc.arg(now), revoked_by = sqlc.arg(revoked_by)
WHERE user_id = sqlc.arg(user_id) AND purpose = 'DEVICE' AND revoked_at IS NULL AND expires_at > sqlc.arg(now);

-- BindDevice makes the token the device's, or finds that it is already. Who
-- made the token counts as for a registration (OpenRegisterTokenExists); a
-- DEVICE token needs its user, who may have made it without being an admin.
-- name: BindDevice :one
UPDATE idp_register_token t
SET device_key = sqlc.arg(device_key)::varchar, device_name = sqlc.arg(device_name)::varchar,
    bound_at = coalesce(t.bound_at, clock_timestamp())
WHERE t.token_hash = $1 AND t.key_id IS NOT NULL
  AND LEAST(t.expires_at, t.revoked_at, t.consumed_at) > clock_timestamp()
  AND (t.device_key IS NULL OR t.device_key = sqlc.arg(device_key)::varchar)
  AND (t.minted_by NOT LIKE 'user:%'
       OR (t.purpose = 'DEVICE' AND t.minted_by = 'user:' || t.user_id::text)
       OR EXISTS (SELECT 1 FROM idp_user_role r WHERE t.minted_by = 'user:' || r.user_id::text AND r.role = 'qits:admin'))
  AND (t.purpose = 'INVITATION' OR EXISTS (SELECT 1 FROM idp_user u WHERE u.id = t.user_id))
RETURNING t.id, t.user_id, t.purpose;

-- BoundToAnother tells why BindDevice found nothing: the token is open, and is
-- another device's. Everything else is one refusal.
-- name: BoundToAnother :one
SELECT EXISTS (
    SELECT 1 FROM idp_register_token t
    WHERE t.token_hash = $1 AND t.device_key <> sqlc.arg(device_key)::varchar
      AND LEAST(t.expires_at, t.revoked_at, t.consumed_at) > clock_timestamp()
);

-- MarkJoined records a success, if the token has not ended meanwhile. A DEVICE
-- token ends 15 minutes after the first one: nothing else would end it early,
-- and it keeps the public path open.
-- name: MarkJoined :execrows
UPDATE idp_register_token t
SET joined_at = coalesce(t.joined_at, clock_timestamp()),
    expires_at = CASE WHEN t.purpose = 'DEVICE' AND t.joined_at IS NULL
                      THEN LEAST(t.expires_at, clock_timestamp() + interval '15 minutes')
                      ELSE t.expires_at END
WHERE t.id = $1 AND t.device_key = sqlc.arg(device_key)::varchar
  AND LEAST(t.expires_at, t.revoked_at, t.consumed_at) > clock_timestamp();

-- DoorOpen: the public path stays open for 15 minutes after the last token, so
-- that downloads finish and the ingress hears of the keys that ended.
-- name: DoorOpen :one
SELECT EXISTS (
    SELECT 1 FROM idp_register_token t
    WHERE t.key_id IS NOT NULL
      AND LEAST(t.expires_at, t.revoked_at, t.consumed_at) > clock_timestamp() - interval '15 minutes'
);

-- EndedKeys are the download keys that ended before the end written into them:
-- with the token, or 15 minutes after a registration, for a running download.
-- name: EndedKeys :many
SELECT t.key_id::varchar AS key_id, t.key_until::timestamptz AS key_until
FROM idp_register_token t
WHERE t.key_until > clock_timestamp()
  AND LEAST(t.expires_at, t.revoked_at, t.consumed_at + interval '15 minutes') <= clock_timestamp();

-- SettleEndedTokens closes the tokens whose device stays: it joined, and its
-- user exists. A minute after the end, no registration and no join is still
-- under way. The device may also have joined with another token of the user.
-- name: SettleEndedTokens :exec
UPDATE idp_register_token t
SET swept_at = clock_timestamp()
WHERE t.device_key IS NOT NULL AND t.swept_at IS NULL
  AND LEAST(t.expires_at, t.revoked_at, t.consumed_at) < clock_timestamp() - interval '1 minute'
  AND EXISTS (SELECT 1 FROM idp_user u WHERE u.id = t.user_id)
  AND EXISTS (SELECT 1 FROM idp_register_token j
              WHERE j.user_id = t.user_id AND j.device_key = t.device_key AND j.joined_at IS NOT NULL);

-- ClaimDevicesToDisconnect takes those whose device goes. Another task takes
-- none of them for 2 minutes. The conditions of SettleEndedTokens again: a
-- user may have come between the two statements.
-- name: ClaimDevicesToDisconnect :many
UPDATE idp_register_token c
SET sweep_at = clock_timestamp() + interval '2 minutes'
WHERE c.id IN (
    SELECT t.id FROM idp_register_token t
    WHERE t.device_key IS NOT NULL AND t.swept_at IS NULL
      AND (t.sweep_at IS NULL OR t.sweep_at <= clock_timestamp())
      AND LEAST(t.expires_at, t.revoked_at, t.consumed_at) < clock_timestamp() - interval '1 minute'
      AND NOT (EXISTS (SELECT 1 FROM idp_user u WHERE u.id = t.user_id)
               AND EXISTS (SELECT 1 FROM idp_register_token j
                           WHERE j.user_id = t.user_id AND j.device_key = t.device_key AND j.joined_at IS NOT NULL))
    ORDER BY t.expires_at
    LIMIT 20
    FOR UPDATE SKIP LOCKED
)
RETURNING c.id, c.user_id, c.device_key::varchar AS device_key,
          LEAST(c.expires_at, c.revoked_at, c.consumed_at)::timestamptz AS ended_at;

-- name: MarkSwept :exec
UPDATE idp_register_token SET swept_at = clock_timestamp() WHERE id = $1;
