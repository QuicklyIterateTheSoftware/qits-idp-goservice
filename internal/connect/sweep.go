package connect

import (
	"context"
	"log/slog"
	"runtime/debug"
	"time"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
)

// LeftDevices is what the Sweeper needs of the register tokens.
type LeftDevices interface {
	LeftDevices(ctx context.Context) ([]domain.LeftDevice, error)
	Swept(ctx context.Context, token uuid.UUID) error
}

// Sweeper disconnects the device of a token that ended without a user who let it in, however it ended.
// Every task runs one. It repeats until it worked, and a read that fails decides nothing.
type Sweeper struct {
	Tokens  LeftDevices
	Network interface {
		Disconnect(ctx context.Context, owner uuid.UUID, publicKey string, since time.Time) error
	}
	Log *slog.Logger
}

const sweepEvery = 30 * time.Second

// clockSkew is how far the clocks of the database and of the network may differ. A device connected
// that long before it asked with the token counts as the token's: rather that than a stranger's stays.
const clockSkew = time.Minute

func (s *Sweeper) Run(ctx context.Context) {
	for {
		s.Sweep(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(sweepEvery):
		}
	}
}

// Sweep is one round.
func (s *Sweeper) Sweep(ctx context.Context) {
	defer func() {
		if p := recover(); p != nil {
			s.Log.Error("the clean-up of devices panicked", "panic", p, "stack", string(debug.Stack()))
		}
	}()
	reading, cancel := context.WithTimeout(ctx, storeTimeout)
	left, err := s.Tokens.LeftDevices(reading)
	cancel()
	if err != nil {
		if ctx.Err() == nil {
			s.Log.Warn("the ended register tokens could not be read; trying again", "error", err)
		}
		return
	}
	for _, d := range left {
		since := d.BoundAt
		if !since.IsZero() {
			since = since.Add(-clockSkew)
		}
		if err := s.Network.Disconnect(ctx, d.Owner, d.PublicKey, since); err != nil {
			if ctx.Err() != nil {
				return
			}
			say := s.Log.Warn
			if time.Since(d.EndedAt) > time.Hour {
				say = s.Log.Error
			}
			say("a device whose register token ended is still connected; trying again", "token", d.Token, "owner", d.Owner, "ended", d.EndedAt, "error", err)
			continue
		}
		if err := s.Tokens.Swept(ctx, d.Token); err != nil {
			s.Log.Warn("a disconnected device could not be recorded; trying again", "token", d.Token, "error", err)
			continue
		}
		s.Log.Info("the device of an ended register token is not connected by it any more", "token", d.Token, "owner", d.Owner)
	}
}
