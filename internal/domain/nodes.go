package domain

import (
	"context"
	"time"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/store"
	"qits.wohlben.eu/qits-integrations-golib/db"
)

// NodesMemory remembers for good that the service of the nodes has answered for devices once.
type NodesMemory struct{ pool *db.Pool }

func NewNodesMemory(pool *db.Pool) *NodesMemory { return &NodesMemory{pool} }

func (m *NodesMemory) HaveDevices(ctx context.Context) (bool, error) {
	return store.New(m.pool).NodesHaveDevices(ctx)
}

func (m *NodesMemory) SetHaveDevices(ctx context.Context) error {
	return store.New(m.pool).SetNodesHaveDevices(ctx)
}

// PeerEnded is what the end of a peer at qits-network-access means here. One that was removed is signed out at once,
// whatever the nodes say. What is left for them is recorded first, so that a crash in between loses nothing.
func (w *WorkstationCredentials) PeerEnded(ctx context.Context, peer EndedPeer) ([]RevokedFamily, error) {
	if !peer.Node {
		if err := store.New(w.pool).RecordEndedPeer(ctx, store.RecordEndedPeerParams{PeerID: toPGUUID(peer.ID), PublicKey: peer.PublicKey, Moved: peer.Moved}); err != nil {
			return nil, err
		}
	}
	if peer.Moved {
		return nil, nil
	}
	return w.RevokeByPeer(ctx, peer.ID)
}

// OwedPeer is an EndedPeer whose work at the nodes is not done, Overdue after an hour.
//
// LastLook: it is done once this look at the nodes succeeds. A removed phone can still register there until its access
// token ends, so until then one look is not enough (lookFor).
type OwedPeer struct {
	EndedPeer
	Overdue, LastLook bool
}

// lookFor is how long a removed phone is looked for at the nodes: the life of its access token and 5 minutes, at least 20.
func (w *WorkstationCredentials) lookFor() time.Duration {
	return max(w.cfg.AndroidClient.AccessTokenTTL+5*time.Minute, 20*time.Minute)
}

// OwedPeers are those of PeerEnded that are not settled, the oldest first.
func (w *WorkstationCredentials) OwedPeers(ctx context.Context) ([]OwedPeer, error) {
	rows, err := store.New(w.pool).ListEndedPeers(ctx, w.lookFor().Seconds())
	if err != nil {
		return nil, err
	}
	owed := make([]OwedPeer, 0, len(rows))
	for _, r := range rows {
		owed = append(owed, OwedPeer{EndedPeer{ID: fromPGUUID(r.PeerID), PublicKey: r.PublicKey, Moved: r.Moved}, r.Overdue, r.LastLook})
	}
	return owed, nil
}

// SettlePeer forgets peer, unless it was recorded as removed since it was read as moved.
func (w *WorkstationCredentials) SettlePeer(ctx context.Context, peer EndedPeer) error {
	return store.New(w.pool).SettleEndedPeer(ctx, store.SettleEndedPeerParams{PeerID: toPGUUID(peer.ID), Moved: peer.Moved})
}

// UsersOfPeer are all who ever signed in on the device, also those who are signed out.
func (w *WorkstationCredentials) UsersOfPeer(ctx context.Context, peerID uuid.UUID) ([]uuid.UUID, error) {
	rows, err := store.New(w.pool).ListUsersOfPeer(ctx, toPGUUID(peerID))
	if err != nil {
		return nil, err
	}
	users := make([]uuid.UUID, 0, len(rows))
	for _, r := range rows {
		users = append(users, fromPGUUID(r))
	}
	return users, nil
}

// SignedInOn are the live sign-ins on a device.
func (w *WorkstationCredentials) SignedInOn(ctx context.Context, peerID uuid.UUID) ([]RevokedFamily, error) {
	return w.familiesOf(ctx, peerID)
}

// RevokeFamilies ends sign-ins and answers those it ended.
func (w *WorkstationCredentials) RevokeFamilies(ctx context.Context, families []RevokedFamily) ([]RevokedFamily, error) {
	return w.revokeAll(ctx, families)
}

// RevokeByDevice ends the sign-ins of owner that are bound to a device which was removed at the nodes. Those of
// others stay: whoever registers the id of a stranger's phone must not sign it out.
func (w *WorkstationCredentials) RevokeByDevice(ctx context.Context, id uuid.UUID, owner string) ([]RevokedFamily, error) {
	families, err := w.familiesOf(ctx, id)
	if err != nil {
		return nil, err
	}
	var theirs []RevokedFamily
	for _, f := range families {
		if f.UserID.String() == owner {
			theirs = append(theirs, f)
		}
	}
	user, err := uuid.Parse(owner)
	if err != nil { // no user of the idp, who has made no links
		return nil, nil
	}
	return w.phoneRemoved(ctx, id, theirs, []uuid.UUID{user})
}
