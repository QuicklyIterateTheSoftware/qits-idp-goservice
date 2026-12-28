package connect

import (
	"context"
	"log/slog"
	"runtime/debug"
	"sync/atomic"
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
	RevokeUnlessAtNodes(ctx context.Context, peerID uuid.UUID, active domain.ActiveAtNodes) (revoked, kept []domain.RevokedFamily, err error)
}

// Follower does at the nodes what the end of a device in qits-network-access means there (qits-5348). A phone moves
// from there with its id and key, so one that is removed there has to leave the nodes too. One whose old entry ended
// because it moved stays signed in, if it is there.
//
// It works through a list in the database, apart from the events, so that nodes that are away hold up nothing else.
// Each entry is tried until it worked; after an hour the log has an error and the gauge says 1.
type Follower struct {
	Sessions PeerSessions // set before the listeners run
	nodes    *Nodes
	log      *slog.Logger
	wake     chan struct{}
	overdue  atomic.Bool
}

func NewFollower(nodes *Nodes, log *slog.Logger) *Follower {
	return &Follower{nodes: nodes, log: log, wake: make(chan struct{}, 1)}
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

// Run works at once when a peer ended, and every 30 s. Every task runs one; doing a thing twice is harmless.
func (f *Follower) Run(ctx context.Context) {
	for {
		f.Follow(ctx)
		select {
		case <-ctx.Done():
			return
		case <-f.wake:
		case <-time.After(followEvery):
		}
	}
}

// Follow is one round.
func (f *Follower) Follow(ctx context.Context) {
	defer func() {
		if p := recover(); p != nil {
			f.log.Error("following ended devices to the nodes panicked", "panic", p, "stack", string(debug.Stack()))
		}
	}()
	reading, cancel := context.WithTimeout(ctx, storeTimeout)
	owed, err := f.Sessions.OwedPeers(reading)
	cancel()
	if err != nil {
		if ctx.Err() == nil {
			f.log.Warn("the ended devices could not be read; trying again", "error", err)
		}
		return
	}
	overdue := false
	for _, peer := range owed {
		err := f.settle(ctx, peer.EndedPeer)
		if err == nil {
			continue
		}
		if ctx.Err() != nil {
			return
		}
		say := f.log.Warn
		if peer.Overdue {
			overdue, say = true, f.log.Error
		}
		say("a device that ended in qits-network-access is not settled at the nodes; trying again", "peerId", peer.ID, "moved", peer.Moved, "error", err)
	}
	f.overdue.Store(overdue)
}

func (f *Follower) settle(ctx context.Context, peer domain.EndedPeer) error {
	if peer.Moved {
		revoked, kept, err := f.Sessions.RevokeUnlessAtNodes(ctx, peer.ID, f.nodes.Active)
		if err != nil {
			return err
		}
		for _, fam := range kept {
			f.log.Info("the old entry of a phone that moved to the nodes ended; its app session stays", "peerId", peer.ID, "familyId", fam.FamilyID, "userId", fam.UserID)
		}
		for _, fam := range revoked {
			f.log.Warn("the old entry of a phone ended as moved, but it is not at the nodes; its app session is revoked", "peerId", peer.ID, "familyId", fam.FamilyID, "userId", fam.UserID)
		}
	} else {
		users, err := f.Sessions.UsersOfPeer(ctx, peer.ID)
		if err != nil {
			return err
		}
		removed, err := f.nodes.RemoveMoved(ctx, peer.ID, peer.PublicKey, users)
		if err != nil {
			return err
		}
		if removed {
			f.log.Info("a device was removed in qits-network-access; it is removed at the nodes too", "peerId", peer.ID)
		}
	}
	return f.Sessions.SettlePeer(ctx, peer)
}

// MetricUnsettled is the metric of the rule ended-device-unsettled in .config/qits/observability.yml.
const MetricUnsettled = "qits.idp.nodes.unsettled.overdue"

// RegisterGauge registers the gauge: 1 while a device is not settled an hour after it ended.
func (f *Follower) RegisterGauge(meter metric.Meter) error {
	_, err := meter.Int64ObservableGauge(MetricUnsettled, metric.WithUnit("1"),
		metric.WithDescription("1 while a device that ended in qits-network-access is not settled at the nodes for an hour"),
		metric.WithInt64Callback(func(_ context.Context, o metric.Int64Observer) error {
			var v int64
			if f.overdue.Load() {
				v = 1
			}
			o.Observe(v)
			return nil
		}))
	return err
}
