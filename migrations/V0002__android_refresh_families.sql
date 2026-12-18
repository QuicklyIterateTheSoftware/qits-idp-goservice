-- qits-4184: the qits-android public client. Its refresh families live as long
-- as a remembered browser device (idle QITS_IDP_DEVICE_IDLE_TTL, absolute
-- QITS_IDP_DEVICE_ABSOLUTE_TTL) and are bound to the network-access peer the
-- phone enrolled as, so revoking the peer ends the session.
--
-- absolute_expires_at and peer_id are written only for qits-android and copied
-- onto every rotation of the family; NULL for every other client.

ALTER TABLE idp_authorization_code
    ADD COLUMN peer_id uuid NULL;

ALTER TABLE idp_workstation_refresh_token
    ADD COLUMN absolute_expires_at timestamp(6) with time zone NULL,
    ADD COLUMN peer_id             uuid NULL;

CREATE INDEX idx_idp_workstation_refresh_token_peer
    ON idp_workstation_refresh_token (peer_id)
    WHERE peer_id IS NOT NULL;
