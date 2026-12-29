package connect

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"slices"
	"time"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
)

// Mover ends the old entry of a phone at qits-network-access once the phone uses the nodes for good (qits-5348). It ends
// as MOVED, so that the phone stays signed in; it must never end by Revoke.
//
// Only a phone that somebody is signed in on with the qits app counts: a computer has an entry there too, and no such sign-in.
//
// Nobody is told when a phone goes back to the old network: it does so by itself when the nodes are silent, stays
// registered there, and tries them again a day later. One handshake at the nodes can be such a try, so uses counts them.
//
// What it saw of the phones is in memory alone. A new task begins again, which only makes it later.
type Mover struct {
	Sessions interface {
		SignedInOn(ctx context.Context, peerID uuid.UUID) ([]domain.RevokedFamily, error)
	}
	Old   *NetworkAccess
	Nodes *Nodes
	Log   *slog.Logger
	Now   func() time.Time // time.Now but in tests

	phones map[uuid.UUID]uses
	failed bool // the log has it
}

const (
	moveEvery = 2 * time.Minute
	// settledAfter is how long a phone is at the nodes at least.
	settledAfter = 24 * time.Hour
	// inUse is how long ago its last handshake is at most. WireGuard makes one every 2 minutes, and the entrance reports late.
	inUse = 5 * time.Minute
	// wentBack is a pause in which it may have used the old network: the app that went back tries the nodes after 24 hours.
	// It is no proof: the app also tries the nodes sooner when the old network is silent for 3 minutes.
	wentBack = 23 * time.Hour
	// apart is how far apart two uses are. The app goes back after 3 minutes without an answer.
	apart = 10 * time.Minute
	// enoughUses: at the first the phone came, at the second it may have found the nodes silent and gone back, and then
	// there is no third within wentBack.
	enoughUses = 3
)

// uses are the times a phone was seen at the nodes with no longer pause than wentBack.
type uses struct {
	seen, counted time.Time
	n             int
}

func (u uses) at(seen time.Time) uses {
	switch {
	case u.n == 0 || seen.Sub(u.seen) >= wentBack:
		return uses{seen, seen, 1}
	case seen.Sub(u.counted) >= apart:
		return uses{seen, seen, u.n + 1}
	}
	u.seen = seen
	return u
}

func (m *Mover) Run(ctx context.Context) {
	for {
		m.Look(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(moveEvery):
		}
	}
}

// Look is one round. While a service is silent or refuses, the old entries stay, and the log says so once.
func (m *Mover) Look(ctx context.Context) {
	defer func() {
		if p := recover(); p != nil {
			m.Log.Error("ending the old entries of moved phones panicked", "panic", p, "stack", string(debug.Stack()))
		}
	}()
	err := m.look(ctx)
	if ctx.Err() != nil {
		return
	}
	if err != nil && !m.failed {
		m.Log.Warn("the old entry of a phone that moved to the nodes cannot be ended now; trying again until it works", "error", err)
	}
	m.failed = err != nil
}

func (m *Mover) look(ctx context.Context) error {
	peers, err := m.Old.AllPeers(ctx)
	if err != nil {
		return err
	}
	var failed []error
	phones := map[uuid.UUID]uses{} // those that are gone are forgotten
	for _, p := range peers {
		id, err := uuid.Parse(p.ID)
		if err != nil {
			continue
		}
		if u, known := m.phones[id]; known {
			phones[id] = u
		}
		if err := m.phone(ctx, id, p, phones); err != nil && !errors.Is(err, errNoDevices) {
			failed = append(failed, fmt.Errorf("device %s: %w", id, err))
		}
	}
	m.phones = phones
	return errors.Join(failed...)
}

func (m *Mover) phone(ctx context.Context, id uuid.UUID, p Peer, phones map[uuid.UUID]uses) error {
	families, err := stored(ctx, func(ctx context.Context) ([]domain.RevokedFamily, error) { return m.Sessions.SignedInOn(ctx, id) })
	if err != nil || len(families) == 0 {
		return err
	}
	d, err := m.Nodes.Active(ctx, id)
	if err != nil {
		return err
	}
	// The end of the entry signs out everybody but the owner of the device at the nodes (Follower.lookForMoved).
	stranger := func(f domain.RevokedFamily) bool { return f.UserID.String() != p.OwnerUserID }
	if d == nil || d.PublicKey != p.PublicKey || d.Owner != p.OwnerUserID || slices.ContainsFunc(families, stranger) || d.LastSeenAt == nil {
		delete(phones, id)
		return nil
	}
	u := phones[id].at(*d.LastSeenAt)
	phones[id] = u
	now := m.Now()
	if d.CreatedAt.IsZero() || now.Sub(d.CreatedAt) < settledAfter || now.Sub(u.seen) > inUse || u.n < enoughUses {
		return nil
	}
	// While no device can connect there, the old entry is the only way.
	if err := m.Nodes.Open(ctx); err != nil {
		return err
	}
	if err := m.Old.Moved(ctx, p.ID); err != nil {
		return err
	}
	m.Log.Info("a phone moved to the nodes for good; its old entry in qits-network-access is ended", "peerId", id, "name", p.Name, "movedAt", d.CreatedAt, "lastSeenAt", u.seen)
	return nil
}
