-- A commissioned token can name the person its agent works for, and a register
-- token the person whose agent made it (qits-5568).
--
-- idp_token.user_id: the database ends the token in the transaction that deletes
-- the person, also when the release before this one deletes them, and refuses a
-- new token for somebody who is gone. That release writes no user_id: its tokens
-- name nobody, as all from before do.
--
-- idp_register_token.minted_for has no foreign key: the list is the record, and
-- keeps it when that person is deleted.

SET LOCAL lock_timeout = '5s';

ALTER TABLE idp_token
    ADD COLUMN user_id uuid NULL REFERENCES idp_user (id) ON DELETE CASCADE;

CREATE INDEX idp_token_user_idx ON idp_token (user_id);

ALTER TABLE idp_register_token
    ADD COLUMN minted_for uuid NULL;
