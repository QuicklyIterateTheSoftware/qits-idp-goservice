-- What the end of a device in qits-network-access still has to do at the nodes
-- (qits-5348). The nodes can be away, and the event must not wait for them, as
-- all later ones would wait behind it. A row goes when its work is done. The
-- release before this one does not read it.

CREATE TABLE idp_ended_peer (
    peer_id     uuid PRIMARY KEY,
    public_key  text NOT NULL,
    -- true: the device moved, and stays signed in if it is at the nodes.
    -- false: it was removed, and has to go there as well.
    moved       boolean NOT NULL,
    recorded_at timestamptz NOT NULL
);
