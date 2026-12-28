package domain

import (
	"context"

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

// ActiveAtNodes says whose active device has the id at the nodes, "" for none. An error is no answer.
type ActiveAtNodes func(ctx context.Context, id uuid.UUID) (owner string, err error)

// RevokeByRevokedPeer is RevokeByPeer for a peer that ended at qits-network-access, which the phone may have left
// before (qits-5348): it registers at the nodes with the same id, and stays signed in there. Only its own person's
// device counts, since anybody can register an id. While the nodes give no answer nothing is revoked.
func (w *WorkstationCredentials) RevokeByRevokedPeer(ctx context.Context, peerID uuid.UUID, active ActiveAtNodes) (revoked, kept []RevokedFamily, err error) {
	families, err := w.familiesOf(ctx, peerID)
	if err != nil || len(families) == 0 { // of a peer that nobody signed in with, the nodes need not be asked
		return nil, nil, err
	}
	owner, err := active(ctx, peerID)
	if err != nil {
		return nil, nil, err
	}
	var lost []RevokedFamily
	for _, f := range families {
		if f.UserID.String() == owner {
			kept = append(kept, f)
		} else {
			lost = append(lost, f)
		}
	}
	revoked, err = w.revokeAll(ctx, lost)
	return revoked, kept, err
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
	return w.revokeAll(ctx, theirs)
}
