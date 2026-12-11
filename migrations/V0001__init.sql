-- Consolidated schema for qits-idp-goservice (qits-3710).
-- Fresh Postgres database; preserves full row compatibility with legacy Java qits-idp (V1-V13).

CREATE TABLE idp_signing_key (
    kid             varchar(64)                 NOT NULL PRIMARY KEY,
    algorithm       varchar(16)                 NOT NULL,
    status          varchar(16)                 NOT NULL CHECK (status IN ('ACTIVE', 'RETIRED')),
    private_key_pem text                        NOT NULL,
    public_key_pem  text                        NOT NULL,
    created_at      timestamp(6) with time zone NOT NULL,
    retired_at      timestamp(6) with time zone
);

CREATE INDEX idx_idp_signing_key_status ON idp_signing_key (status, created_at);

CREATE TABLE idp_client (
    client_id    varchar(128)                NOT NULL PRIMARY KEY,
    secret_hash  varchar(255)                NOT NULL,
    owner        varchar(128)                NOT NULL,
    context_kind varchar(32)                 NOT NULL,
    context_id   varchar(256)                NOT NULL,
    claims       varchar(1024),
    git_refs     text,
    created_at   timestamp(6) with time zone NOT NULL
);

CREATE INDEX idx_idp_client_owner ON idp_client (owner, created_at);

CREATE TABLE idp_service_client (
    client_id            varchar(128) NOT NULL PRIMARY KEY,
    secret_hash          varchar(255) NOT NULL,
    previous_secret_hash varchar(255),
    previous_valid_until timestamptz,
    created_by           varchar(128) NOT NULL,
    created_at           timestamptz  NOT NULL,
    rotated_at           timestamptz
);

CREATE TABLE idp_seed (
    id        smallint     NOT NULL PRIMARY KEY CHECK (id = 1),
    client_id varchar(128) NOT NULL,
    seeded_at timestamptz  NOT NULL
);

CREATE TABLE idp_adoption (
    id         smallint    NOT NULL PRIMARY KEY CHECK (id = 1),
    adopted_at timestamptz NOT NULL
);

CREATE TABLE idp_token (
    id           uuid         NOT NULL PRIMARY KEY,
    subject      varchar(128) NOT NULL,
    token_hash   varchar(255) NOT NULL,
    owner        varchar(128) NOT NULL,
    context_kind varchar(32)  NOT NULL,
    context_id   varchar(256) NOT NULL,
    claims       varchar(1024),
    git_refs     text,
    created_at   timestamptz  NOT NULL,
    expires_at   timestamptz
);

CREATE UNIQUE INDEX idp_token_token_hash_uq ON idp_token (token_hash);
CREATE UNIQUE INDEX idp_token_subject_uq ON idp_token (subject);
CREATE INDEX idp_token_owner_idx ON idp_token (owner);

CREATE TABLE idp_user (
    id            uuid                        NOT NULL PRIMARY KEY,
    username      varchar(128)                NOT NULL UNIQUE,
    password_hash varchar(255),
    created_at    timestamp(6) with time zone NOT NULL
);

CREATE TABLE idp_register_token (
    id              uuid                        NOT NULL PRIMARY KEY,
    token_hash      varchar(255)                NOT NULL UNIQUE,
    minted_by       varchar(128)                NOT NULL,
    created_at      timestamp(6) with time zone NOT NULL,
    consumed_at     timestamp(6) with time zone,
    created_user_id uuid                        REFERENCES idp_user (id)
);

CREATE TABLE idp_user_role (
    user_id    uuid                        NOT NULL REFERENCES idp_user (id),
    role       varchar(128)                NOT NULL,
    created_at timestamp(6) with time zone NOT NULL,
    PRIMARY KEY (user_id, role)
);

CREATE TABLE idp_webauthn_credential (
    credential_id        varchar(1364)               NOT NULL PRIMARY KEY,
    user_id              uuid                        NOT NULL REFERENCES idp_user (id),
    aaguid               uuid                        NOT NULL,
    public_key           bytea                       NOT NULL,
    public_key_algorithm bigint                      NOT NULL,
    counter              bigint                      NOT NULL,
    created_at           timestamp(6) with time zone NOT NULL
);

CREATE INDEX idx_idp_webauthn_credential_user ON idp_webauthn_credential (user_id);

CREATE TABLE idp_device (
    id                  uuid                        NOT NULL PRIMARY KEY,
    user_id             uuid                        NOT NULL REFERENCES idp_user (id),
    label               varchar(200)                NOT NULL,
    created_at          timestamp(6) with time zone NOT NULL,
    last_used_at        timestamp(6) with time zone NOT NULL,
    expires_at          timestamp(6) with time zone NOT NULL,
    absolute_expires_at timestamp(6) with time zone NOT NULL,
    revoked_at          timestamp(6) with time zone
);

CREATE INDEX idx_idp_device_user ON idp_device (user_id);

CREATE TABLE idp_device_secret (
    token_hash    varchar(255)                NOT NULL PRIMARY KEY,
    device_id     uuid                        NOT NULL REFERENCES idp_device (id) ON DELETE CASCADE,
    created_at    timestamp(6) with time zone NOT NULL,
    superseded_at timestamp(6) with time zone
);

CREATE INDEX idx_idp_device_secret_device ON idp_device_secret (device_id);

CREATE TABLE idp_session (
    id         uuid                        NOT NULL PRIMARY KEY,
    token_hash varchar(255)                NOT NULL UNIQUE,
    user_id    uuid                        NOT NULL REFERENCES idp_user (id),
    created_at timestamp(6) with time zone NOT NULL,
    expires_at timestamp(6) with time zone NOT NULL,
    revoked_at timestamp(6) with time zone,
    device_id  uuid                        REFERENCES idp_device (id) ON DELETE SET NULL
);

CREATE INDEX idx_idp_session_user ON idp_session (user_id, created_at);
CREATE INDEX idx_idp_session_device ON idp_session (device_id);

CREATE TABLE idp_authorization_code (
    id             uuid                        NOT NULL PRIMARY KEY,
    code_hash      varchar(255)                NOT NULL UNIQUE,
    client_id      varchar(255)                NOT NULL,
    user_id        uuid                        NOT NULL REFERENCES idp_user (id),
    redirect_uri   varchar(2048)               NOT NULL,
    code_challenge varchar(128)                NOT NULL,
    created_at     timestamp(6) with time zone NOT NULL,
    expires_at     timestamp(6) with time zone NOT NULL,
    consumed_at    timestamp(6) with time zone
);

CREATE INDEX idx_idp_authorization_code_user ON idp_authorization_code (user_id, created_at);

CREATE TABLE idp_workstation_refresh_token (
    id         uuid                        NOT NULL PRIMARY KEY,
    family_id  uuid                        NOT NULL,
    client_id  varchar(255)                NOT NULL,
    token_hash varchar(255)                NOT NULL UNIQUE,
    user_id    uuid                        NOT NULL REFERENCES idp_user (id),
    created_at timestamp(6) with time zone NOT NULL,
    expires_at timestamp(6) with time zone NOT NULL,
    used_at    timestamp(6) with time zone,
    revoked_at timestamp(6) with time zone
);

CREATE INDEX idx_idp_workstation_refresh_token_user ON idp_workstation_refresh_token (user_id, created_at);
CREATE INDEX idx_idp_workstation_refresh_token_family ON idp_workstation_refresh_token (family_id);
CREATE INDEX idx_idp_workstation_refresh_token_client ON idp_workstation_refresh_token (client_id);
