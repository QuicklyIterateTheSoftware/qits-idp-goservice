-- qits-5348: how often a right token was refused for a name or a closed entrance.
-- Such a refusal binds the token to no device, so without a limit its holder
-- could try out the names of the person's devices. Counted here, so that a
-- restart and other tasks count on.
--
-- Only a column with a default: a task of the release before this one runs beside
-- the new one during a deployment, and again after a rollback.

SET LOCAL lock_timeout = '5s';

ALTER TABLE idp_register_token
    ADD COLUMN refusals integer NOT NULL DEFAULT 0;
