package connect

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel/metric"

	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
)

// PeerSessions is what the Follower needs of the sign-ins (domain.WorkstationCredentials).
type PeerSessions interface {
	PeerEnded(ctx context.Context, peer domain.EndedPeer) ([]domain.RevokedFamily, error)
	OwedPeers(ctx context.Context) ([]domain.OwedPeer, error)
	SettlePeer(ctx context.Context, peer domain.EndedPeer) error
	UsersOfPeer(ctx context.Context, peerID uuid.UUID) ([]uuid.UUID, error)
	SignedInOn(ctx context.Context, peerID uuid.UUID) ([]domain.RevokedFamily, error)
	RevokeFamilies(ctx context.Context, families []domain.RevokedFamily) ([]domain.RevokedFamily, error)
}

// Follower does at the nodes what the end of a device in qits-network-access means there (qits-5348). A phone moves
// from there with its id and key, so one that is removed there has to leave the nodes too. One whose old entry ended
// because it moved stays signed in, if it is there.
//
// It works through a list in the database, apart from the events, so that nodes that are away hold up nothing else.
// Each entry is tried on its own until it worked; after an hour the log has an error and the gauge says 1.
type Follower struct {
	Sessions PeerSessions // set before the listeners run
	nodes    *Nodes
	log      *slog.Logger
	wake     chan struct{}

	mu      sync.Mutex
	working map[domain.EndedPeer]bool // none is worked on twice at a time
	overdue map[domain.EndedPeer]bool
	warned  map[domain.EndedPeer]bool // that the nodes refuse, once for each
}

func NewFollower(nodes *Nodes, log *slog.Logger) *Follower {
	return &Follower{nodes: nodes, log: log, wake: make(chan struct{}, 1),
		working: map[domain.EndedPeer]bool{}, overdue: map[domain.EndedPeer]bool{}, warned: map[domain.EndedPeer]bool{}}
}

// PeerEnded is for domain.PeerRevokedListener.
func (f *Follower) PeerEnded(ctx context.Context, peer domain.EndedPeer) ([]domain.RevokedFamily, error) {
	revoked, err := f.Sessions.PeerEnded(ctx, peer)
	select {
	case f.wake <- struct{}{}:
	default:
	}
	return revoked, err
}

const followEvery = 30 * time.Second

// Run works at once when a peer ended, and every 30 s. It does not wait for a round: a new entry never waits for old
// ones that hang. Every task runs one; doing a thing twice is harmless.
func (f *Follower) Run(ctx context.Context) {
	var rounds sync.WaitGroup
	defer rounds.Wait()
	for {
		f.round(ctx, &rounds)
		select {
		case <-ctx.Done():
			return
		case <-f.wake:
		case <-time.After(followEvery):
		}
	}
}

// Follow is one round, to its end.
func (f *Follower) Follow(ctx context.Context) {
	var round sync.WaitGroup
	f.round(ctx, &round)
	round.Wait()
}

// round starts the work on every entry that nobody works on yet.
func (f *Follower) round(ctx context.Context, wg *sync.WaitGroup) {
	owed, err := stored(ctx, f.Sessions.OwedPeers)
	if err != nil {
		if ctx.Err() == nil {
			f.log.Warn("the ended devices could not be read; trying again", "error", err)
		}
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	gone := func(p domain.EndedPeer, _ bool) bool { // settled, perhaps by another task
		return !slices.ContainsFunc(owed, func(o domain.OwedPeer) bool { return o.EndedPeer == p })
	}
	maps.DeleteFunc(f.overdue, gone)
	maps.DeleteFunc(f.warned, gone)
	for _, peer := range owed {
		if f.working[peer.EndedPeer] {
			continue
		}
		f.working[peer.EndedPeer] = true
		wg.Go(func() { f.work(ctx, peer) })
	}
}

func (f *Follower) work(ctx context.Context, peer domain.OwedPeer) {
	defer func() {
		if p := recover(); p != nil {
			f.log.Error("following an ended device to the nodes panicked", "peerId", peer.ID, "panic", p, "stack", string(debug.Stack()))
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		delete(f.working, peer.EndedPeer)
	}()
	err := f.look(ctx, peer.EndedPeer)
	if err == nil && peer.LastLook {
		_, err = stored(ctx, func(ctx context.Context) (struct{}, error) {
			return struct{}{}, f.Sessions.SettlePeer(ctx, peer.EndedPeer)
		})
	}
	if err != nil && ctx.Err() != nil {
		return
	}
	f.mu.Lock()
	if err != nil && peer.Overdue {
		f.overdue[peer.EndedPeer] = true
	} else {
		delete(f.overdue, peer.EndedPeer)
	}
	f.mu.Unlock()
	if err != nil {
		say := f.log.Warn
		if peer.Overdue {
			say = f.log.Error
		}
		say("a device that ended in qits-network-access is not settled at the nodes; trying again", "peerId", peer.ID, "moved", peer.Moved, "error", err)
	}
}

// look does what is to do at the nodes now.
func (f *Follower) look(ctx context.Context, peer domain.EndedPeer) error {
	if peer.Moved {
		return f.lookForMoved(ctx, peer)
	}
	users, err := stored(ctx, func(ctx context.Context) ([]uuid.UUID, error) { return f.Sessions.UsersOfPeer(ctx, peer.ID) })
	if err != nil {
		return err
	}
	removed, err := f.nodes.RemoveMoved(ctx, peer.ID, peer.PublicKey, users)
	if errors.Is(err, errNoDevices) {
		f.neverSeen(peer, err)
		return nil
	} else if err != nil {
		return err
	}
	if removed {
		f.log.Info("a device was removed in qits-network-access; it is removed at the nodes too", "peerId", peer.ID)
	}
	return nil
}

// lookForMoved keeps the sign-ins of a phone that is at the nodes with its id. Only its own person's device counts,
// since anybody can register an id. While the nodes give no answer nothing is revoked.
func (f *Follower) lookForMoved(ctx context.Context, peer domain.EndedPeer) error {
	families, err := stored(ctx, func(ctx context.Context) ([]domain.RevokedFamily, error) { return f.Sessions.SignedInOn(ctx, peer.ID) })
	if err != nil || len(families) == 0 { // the nodes need not be asked about a phone that nobody is signed in on
		return err
	}
	d, err := f.nodes.Active(ctx, peer.ID)
	if errors.Is(err, errNoDevices) {
		f.neverSeen(peer, err)
	} else if err != nil {
		return err
	}
	var lost []domain.RevokedFamily
	for _, fam := range families {
		if d != nil && fam.UserID.String() == d.Owner {
			f.log.Info("the old entry of a phone that moved to the nodes ended; its app session stays", "peerId", peer.ID, "familyId", fam.FamilyID, "userId", fam.UserID)
		} else {
			lost = append(lost, fam)
		}
	}
	revoked, err := stored(ctx, func(ctx context.Context) ([]domain.RevokedFamily, error) { return f.Sessions.RevokeFamilies(ctx, lost) })
	for _, fam := range revoked {
		f.log.Warn("the old entry of a phone ended as moved, but it is not at the nodes; its app session is revoked", "peerId", peer.ID, "familyId", fam.FamilyID, "userId", fam.UserID)
	}
	return err
}

// neverSeen warns when nodes that were never seen are there after all and refuse the idp: a phone may be there.
func (f *Follower) neverSeen(peer domain.EndedPeer, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !errors.Is(err, errRefusing) || f.warned[peer] {
		return
	}
	f.warned[peer] = true
	f.log.Warn("the nodes never answered for devices and refuse the idp now, so it takes them as having none; if a device that ended in qits-network-access is there, it stays connected",
		"peerId", peer.ID, "moved", peer.Moved, "error", err)
}

// stored is one step at the database, which may hang.
func stored[T any](ctx context.Context, step func(context.Context) (T, error)) (T, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	return step(ctx)
}

// MetricUnsettled is the metric of the rule ended-device-unsettled in .config/qits/observability.yml.
const MetricUnsettled = "qits.idp.nodes.unsettled.overdue"

// RegisterGauge registers the gauge: 1 while a device is not settled an hour after it ended.
func (f *Follower) RegisterGauge(meter metric.Meter) error {
	_, err := meter.Int64ObservableGauge(MetricUnsettled, metric.WithUnit("1"),
		metric.WithDescription("1 while a device that ended in qits-network-access is not settled at the nodes for an hour"),
		metric.WithInt64Callback(func(_ context.Context, o metric.Int64Observer) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			var v int64
			if len(f.overdue) > 0 {
				v = 1
			}
			o.Observe(v)
			return nil
		}))
	return err
}
