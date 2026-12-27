-- A register token can also connect one device to the private network, and a
-- token of the new purpose DEVICE does only that, for a user who exists
-- (qits-5479).
--
-- A token that connects has a download key: key_id names it, and key_until is
-- the end written into it, which stays when the token ends earlier. A token
-- without one is what the release before mints; it registers and no more.
--
-- device_key is the WireGuard public key of the first device that asked: from
-- then on the token is that device's alone. joined_at is its first success.
-- device_kept: whoever registered said that the device is theirs. A stranger may
-- have used the link first, so without that it does not become the person's.
-- The release before this one never asks. A person who registers with it, while
-- both run during a deployment, loses the device and connects it again.
-- sweep_at and swept_at belong to the clean-up after the token's end
-- (internal/connect, Sweeper).
--
-- The checks hold the release before this one, which runs beside it during a
-- deployment and again after a rollback: it can neither register a user with a
-- DEVICE token, nor register an invited person under another id than the one
-- their device was connected for.
--
-- idp_download_signing_key holds one row: the Ed25519 seed that signs the
-- download keys.

SET LOCAL lock_timeout = '5s';

ALTER TABLE idp_register_token
    ADD COLUMN purpose     varchar(16) NOT NULL DEFAULT 'INVITATION',
    ADD COLUMN key_id      varchar(22) NULL UNIQUE,
    ADD COLUMN key_until   timestamp(6) with time zone NULL,
    ADD COLUMN device_key  varchar(44) NULL,
    ADD COLUMN device_name varchar(63) NULL,
    ADD COLUMN bound_at    timestamp(6) with time zone NULL,
    ADD COLUMN joined_at   timestamp(6) with time zone NULL,
    ADD COLUMN device_kept boolean NOT NULL DEFAULT false,
    ADD COLUMN sweep_at    timestamp(6) with time zone NULL,
    ADD COLUMN swept_at    timestamp(6) with time zone NULL,
    ADD CONSTRAINT idp_register_token_purpose CHECK (purpose IN ('INVITATION', 'DEVICE')),
    ADD CONSTRAINT idp_register_token_device_registers_nobody
        CHECK (purpose = 'INVITATION' OR (consumed_at IS NULL AND key_id IS NOT NULL)),
    ADD CONSTRAINT idp_register_token_registers_the_reserved
        CHECK (key_id IS NULL OR created_user_id IS NULL OR created_user_id = user_id),
    ADD CONSTRAINT idp_register_token_key_has_an_end CHECK ((key_id IS NULL) = (key_until IS NULL)),
    ADD CONSTRAINT idp_register_token_bound_is_whole
        CHECK ((device_key IS NULL) = (bound_at IS NULL) AND (device_key IS NULL) = (device_name IS NULL)),
    ADD CONSTRAINT idp_register_token_joined_is_bound CHECK (joined_at IS NULL OR device_key IS NOT NULL),
    ADD CONSTRAINT idp_register_token_kept_has_joined CHECK (NOT device_kept OR joined_at IS NOT NULL);

CREATE TABLE idp_download_signing_key (
    id         smallint PRIMARY KEY CHECK (id = 1),
    seed       bytea NOT NULL CHECK (octet_length(seed) = 32),
    created_at timestamp(6) with time zone NOT NULL
);
