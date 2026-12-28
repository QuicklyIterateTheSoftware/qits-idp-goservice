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
INSERT INTO idp_register_token (id, token_hash, minted_by, created_at, expires_at, key_id, key_until, minted_for)
VALUES ($1, $2, $3, $4, $5, $6, $5, $7);

-- LockUser makes a mint for the user, their deletion and the next mint wait for
-- each other. Take it before any row that belongs to the user: domain.Users.Delete
-- has the order. Not FOR UPDATE: that conflicts with the foreign key of a new
-- session or refresh token, whose transaction holds a row the deletion wants.
-- name: LockUser :one
SELECT id FROM idp_user WHERE id = $1 FOR NO KEY UPDATE;

-- ReplaceOldestDeviceToken makes room, after the lock: of a user with max_open
-- tokens it ends the oldest that no device has used. A device that asks at the
-- same time wins or is refused; then there may be no room.
-- name: ReplaceOldestDeviceToken :exec
UPDATE idp_register_token
SET revoked_at = clock_timestamp(), revoked_by = sqlc.arg(revoked_by)
WHERE id = (SELECT o.id FROM idp_register_token o
            WHERE o.user_id = sqlc.arg(user_id)::uuid AND o.purpose = 'DEVICE' AND o.device_key IS NULL
              AND LEAST(o.expires_at, o.revoked_at) > clock_timestamp()
            ORDER BY o.created_at, o.id LIMIT 1 FOR UPDATE)
  AND (SELECT count(*) FROM idp_register_token t
       WHERE t.user_id = sqlc.arg(user_id)::uuid AND t.purpose = 'DEVICE'
         AND LEAST(t.expires_at, t.revoked_at) > clock_timestamp()) >= sqlc.arg(max_open)::bigint;

-- InsertDeviceToken comes after the lock. It inserts nothing when the user has
-- max_open tokens: each of them keeps the public path open.
-- name: InsertDeviceToken :execrows
INSERT INTO idp_register_token (id, token_hash, minted_by, created_at, expires_at, key_id, key_until, purpose, user_id, minted_for)
SELECT $1, $2, $3, $4, $5, $6, $5, 'DEVICE', sqlc.arg(user_id)::uuid, sqlc.narg(minted_for)::uuid
WHERE (SELECT count(*) FROM idp_register_token t
       WHERE t.user_id = sqlc.arg(user_id)::uuid AND t.purpose = 'DEVICE'
         AND LEAST(t.expires_at, t.revoked_at) > clock_timestamp()) < sqlc.arg(max_open)::bigint;

-- name: RevokeDeviceTokensOfUser :exec
UPDATE idp_register_token
SET revoked_at = sqlc.arg(now), revoked_by = sqlc.arg(revoked_by)
WHERE user_id = sqlc.arg(user_id) AND purpose = 'DEVICE' AND revoked_at IS NULL AND expires_at > sqlc.arg(now);

-- BindDevice makes the token the device's, or finds that it is already. Who
-- made the token counts as for a registration (OpenRegisterTokenExists); a
-- DEVICE token needs its user, who may have made it without being an admin.
-- The first name stays, as the network keeps it: the register page shows it, and
-- the device must not change it later. Only a DEVICE token's name can be taken
-- already, and then the device asks again with another one.
-- name: BindDevice :one
UPDATE idp_register_token t
SET device_key = sqlc.arg(device_key)::varchar, device_name = CASE WHEN t.device_name IS NULL OR (t.purpose = 'DEVICE' AND t.joined_at IS NULL)
                       THEN sqlc.arg(device_name)::varchar ELSE t.device_name END,
    bound_at = coalesce(t.bound_at, clock_timestamp())
WHERE t.token_hash = $1 AND t.key_id IS NOT NULL
  AND LEAST(t.expires_at, t.revoked_at, t.consumed_at) > clock_timestamp()
  AND (t.device_key IS NULL OR t.device_key = sqlc.arg(device_key)::varchar)
  AND (t.minted_by NOT LIKE 'user:%'
       OR (t.purpose = 'DEVICE' AND t.minted_by = 'user:' || t.user_id::text)
       OR EXISTS (SELECT 1 FROM idp_user_role r WHERE t.minted_by = 'user:' || r.user_id::text AND r.role = 'qits:admin'))
  AND (t.minted_for IS NULL OR EXISTS (SELECT 1 FROM idp_user_role r WHERE r.user_id = t.minted_for AND r.role = 'qits:admin'))
  AND (t.purpose = 'INVITATION' OR EXISTS (SELECT 1 FROM idp_user u WHERE u.id = t.user_id))
RETURNING t.id, t.user_id, t.purpose;

-- CheckDevice finds what BindDevice would bind, with the same conditions, and
-- writes nothing.
-- name: CheckDevice :one
SELECT t.id, t.user_id, t.purpose, (t.device_key IS NOT NULL)::boolean AS asked, (t.joined_at IS NOT NULL)::boolean AS joined, t.refusals
FROM idp_register_token t
WHERE t.token_hash = $1 AND t.key_id IS NOT NULL
  AND LEAST(t.expires_at, t.revoked_at, t.consumed_at) > clock_timestamp()
  AND (t.device_key IS NULL OR t.device_key = sqlc.arg(device_key)::varchar)
  AND (t.minted_by NOT LIKE 'user:%'
       OR (t.purpose = 'DEVICE' AND t.minted_by = 'user:' || t.user_id::text)
       OR EXISTS (SELECT 1 FROM idp_user_role r WHERE t.minted_by = 'user:' || r.user_id::text AND r.role = 'qits:admin'))
  AND (t.minted_for IS NULL OR EXISTS (SELECT 1 FROM idp_user_role r WHERE r.user_id = t.minted_for AND r.role = 'qits:admin'))
  AND (t.purpose = 'INVITATION' OR EXISTS (SELECT 1 FROM idp_user u WHERE u.id = t.user_id));

-- CountRefusal counts one more refusal of a right token and answers how many.
-- name: CountRefusal :one
UPDATE idp_register_token SET refusals = refusals + 1 WHERE id = $1 RETURNING refusals;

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
-- A token that nobody used or revoked counts only while its maker may make it,
-- as in BindDevice.
-- name: DoorOpen :one
SELECT EXISTS (
    SELECT 1 FROM idp_register_token t
    WHERE t.key_id IS NOT NULL
      AND LEAST(t.expires_at, t.revoked_at, t.consumed_at) > clock_timestamp() - interval '15 minutes'
      AND (t.revoked_at IS NOT NULL OR t.consumed_at IS NOT NULL
           OR ((t.minted_by NOT LIKE 'user:%'
                OR (t.purpose = 'DEVICE' AND t.minted_by = 'user:' || t.user_id::text)
                OR EXISTS (SELECT 1 FROM idp_user_role r WHERE t.minted_by = 'user:' || r.user_id::text AND r.role = 'qits:admin'))
               AND (t.minted_for IS NULL OR EXISTS (SELECT 1 FROM idp_user_role r WHERE r.user_id = t.minted_for AND r.role = 'qits:admin'))))
);

-- EndedKeys are the download keys that ended before the end written into them:
-- with the token, or 10 minutes after a registration, for a running download.
-- That is 5 minutes before the door closes (DoorOpen), so the ingress hears of it.
-- name: EndedKeys :many
SELECT t.key_id::varchar AS key_id, t.key_until::timestamptz AS key_until
FROM idp_register_token t
WHERE t.key_until > clock_timestamp()
  AND LEAST(t.expires_at, t.revoked_at, t.consumed_at + interval '10 minutes') <= clock_timestamp();

-- JoinedDevice is what a person sees of the device before they register.
-- name: JoinedDevice :one
SELECT device_name::varchar AS device_name, joined_at::timestamptz AS joined_at
FROM idp_register_token
WHERE token_hash = $1 AND purpose = 'INVITATION' AND joined_at IS NOT NULL;

-- SettleEndedTokens closes the tokens whose device stays: its user exists and
-- let it in, by a DEVICE token or by saying at the registration that it is
-- theirs. That may have been with another token. A minute after the end, no
-- registration and no join is still under way.
-- name: SettleEndedTokens :exec
UPDATE idp_register_token t
SET swept_at = clock_timestamp()
WHERE t.device_key IS NOT NULL AND t.swept_at IS NULL
  AND LEAST(t.expires_at, t.revoked_at, t.consumed_at) < clock_timestamp() - interval '1 minute'
  AND EXISTS (SELECT 1 FROM idp_user u WHERE u.id = t.user_id)
  AND EXISTS (SELECT 1 FROM idp_register_token j
              WHERE j.user_id = t.user_id AND j.device_key = t.device_key AND j.joined_at IS NOT NULL
                AND (j.purpose = 'DEVICE' OR j.device_kept));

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
                           WHERE j.user_id = t.user_id AND j.device_key = t.device_key AND j.joined_at IS NOT NULL
                AND (j.purpose = 'DEVICE' OR j.device_kept)))
    ORDER BY t.expires_at
    LIMIT 5
    FOR UPDATE SKIP LOCKED
)
RETURNING c.id, c.user_id, c.purpose, c.device_key::varchar AS device_key, c.bound_at::timestamptz AS bound_at,
          LEAST(c.expires_at, c.revoked_at, c.consumed_at)::timestamptz AS ended_at;

-- name: MarkSwept :exec
UPDATE idp_register_token SET swept_at = clock_timestamp() WHERE id = $1;

-- MadeOnServer is what `connect-device` made since a moment (qits-5482).
-- name: MadeOnServer :many
SELECT t.id, t.purpose, t.created_at, t.expires_at, u.username
FROM idp_register_token t
LEFT JOIN idp_user u ON u.id = t.user_id
WHERE t.minted_by = $1 AND t.created_at > $2
ORDER BY t.created_at;

-- name: NodesHaveDevices :one
SELECT EXISTS (SELECT 1 FROM idp_nodes_have_devices);

-- name: SetNodesHaveDevices :exec
INSERT INTO idp_nodes_have_devices (seen_at) VALUES (clock_timestamp()) ON CONFLICT DO NOTHING;

-- name: RecordEndedPeer :exec
INSERT INTO idp_ended_peer (peer_id, public_key, moved, recorded_at) VALUES ($1, $2, $3, clock_timestamp())
ON CONFLICT (peer_id) DO UPDATE SET
    -- The time of the removal counts, when the peer moved first.
    recorded_at = CASE WHEN idp_ended_peer.moved AND NOT excluded.moved THEN excluded.recorded_at ELSE idp_ended_peer.recorded_at END,
    moved = idp_ended_peer.moved AND excluded.moved;

-- name: ListEndedPeers :many
SELECT peer_id, public_key, moved, (recorded_at < clock_timestamp() - interval '1 hour')::boolean AS overdue,
    (moved OR recorded_at < clock_timestamp() - make_interval(secs => sqlc.arg(look_seconds)::float8))::boolean AS last_look
FROM idp_ended_peer
ORDER BY recorded_at;

-- name: SettleEndedPeer :exec
DELETE FROM idp_ended_peer WHERE peer_id = $1 AND moved = $2;

-- name: ListUsersOfPeer :many
SELECT t.user_id FROM idp_workstation_refresh_token t WHERE t.peer_id = $1
UNION
SELECT c.user_id FROM idp_authorization_code c WHERE c.peer_id = $1;

-- LockSignInOnPhone finds the caller's sign-in on the phone that asks, and makes
-- its end wait for this transaction. None: it ended, and the access token of the
-- phone only lives on for some minutes.
-- name: LockSignInOnPhone :one
SELECT family_id FROM idp_workstation_refresh_token
WHERE peer_id = $1 AND user_id = $2 AND revoked_at IS NULL
LIMIT 1
FOR SHARE;

-- name: SetTokenMadeOn :exec
UPDATE idp_register_token SET made_on = $2 WHERE id = $1;

-- RevokeTokensMadeOn ends the open tokens that a user made on a phone. It comes
-- after the end of the sign-in, in one transaction, so it sees what
-- LockSignInOnPhone let through. The user is locked before both (LockUser).
-- name: RevokeTokensMadeOn :execrows
UPDATE idp_register_token
SET revoked_at = clock_timestamp(), revoked_by = sqlc.arg(revoked_by)
WHERE made_on = sqlc.arg(made_on)::uuid AND minted_by = sqlc.arg(minted_by)
  AND LEAST(expires_at, revoked_at, consumed_at) > clock_timestamp();
