-- One row says that the service of the nodes has answered for devices once
-- (qits-5348). From then on a phone may have moved there, so a failed question
-- is no answer. Without the row there is no such service, or an older one, and
-- the idp works as before. The release before this one does not read it.

CREATE TABLE idp_nodes_have_devices (
    one     boolean PRIMARY KEY DEFAULT true CHECK (one),
    seen_at timestamptz NOT NULL
);
