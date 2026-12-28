-- A register token remembers the phone it was made on (qits-5348), so that it ends
-- when that phone is removed: whoever has the phone could have made it, to let
-- another device in. NULL: made with no token of the qits app, or before this. The
-- release before this one names no phone when it mints.

SET LOCAL lock_timeout = '5s';

ALTER TABLE idp_register_token
    ADD COLUMN made_on uuid NULL;
