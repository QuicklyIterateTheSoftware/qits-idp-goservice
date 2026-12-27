-- A register token has an end, and an admin can take it back (qits-5478).
--
-- now() is read once, here: every row from before ends 7 days after this ran.
-- The default stays, for a task of the release before this one, which runs
-- beside the new one during a deployment and again after a rollback, and names
-- no end when it mints.
--
-- That release also does not look at the end or the revocation when it spends a
-- token. The two checks refuse it there, so its registration rolls back.
--
-- created_username keeps the name of the user it made: created_user_id is
-- cleared when that user is deleted, and the list is the record.
--
-- user_id is reserved for the user the token will make, before there is one, so
-- it has no foreign key. A release before this one gives that user an id of its
-- own: for a spent token, created_user_id is the one that counts.

SET LOCAL lock_timeout = '5s';

ALTER TABLE idp_register_token
    ADD COLUMN expires_at       timestamp(6) with time zone NOT NULL DEFAULT (now() + interval '7 days'),
    ADD COLUMN revoked_at       timestamp(6) with time zone NULL,
    ADD COLUMN revoked_by       varchar(128) NULL,
    ADD COLUMN created_username varchar(128) NULL,
    ADD COLUMN user_id          uuid NOT NULL DEFAULT gen_random_uuid(),
    ADD CONSTRAINT idp_register_token_spent_before_end CHECK (consumed_at IS NULL OR consumed_at < expires_at),
    ADD CONSTRAINT idp_register_token_spent_or_revoked CHECK (consumed_at IS NULL OR revoked_at IS NULL);

UPDATE idp_register_token t
SET created_username = u.username, user_id = u.id
FROM idp_user u
WHERE u.id = t.created_user_id;
