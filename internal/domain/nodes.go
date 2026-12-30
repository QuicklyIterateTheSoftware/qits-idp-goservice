package domain

import (
	"context"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/store"
)

// UsersOfPeer are all who ever signed in on the device or began to, also those who are signed out.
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

// RevokeByDevice ends the sign-ins of owner that are bound to a device which was removed at the nodes. Those of
// others stay: whoever registers the id of a stranger's phone must not sign it out.
func (w *WorkstationCredentials) RevokeByDevice(ctx context.Context, id uuid.UUID, owner string) ([]RevokedFamily, error) {
	user, err := uuid.Parse(owner)
	if err != nil { // no user of the idp, so nobody is signed in
		return nil, nil
	}
	return w.phoneRemoved(ctx, id, []uuid.UUID{user})
}
