package connect

import (
	"context"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
)

// ServerTokens is what ServerWatch needs of the register tokens.
type ServerTokens interface {
	MadeOnServer(ctx context.Context, since time.Time) ([]domain.ServerToken, error)
}

// ServerWatch puts each token that somebody made on the server (`connect-device`, qits-5482) into the
// service's log. The command cannot: it is a process of its own, whose output only that person sees.
// Every task says it.
type ServerWatch struct {
	Tokens ServerTokens
	Log    *slog.Logger

	since  time.Time
	said   map[uuid.UUID]bool // by id, since two of the same second look alike; there are few
	failed bool
}

// Run looks until ctx ends.
func (w *ServerWatch) Run(ctx context.Context) {
	for {
		w.Look(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(lookEvery):
		}
	}
}

// Look is one round. It goes back as far as such a token can live before this task began: one may have
// been made while no task ran.
func (w *ServerWatch) Look(ctx context.Context) {
	if w.since.IsZero() {
		w.since, w.said = time.Now().Add(-domain.MintedOnServerTTL), map[uuid.UUID]bool{}
	}
	reading, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	made, err := w.Tokens.MadeOnServer(reading, w.since)
	if err != nil {
		if ctx.Err() == nil && !w.failed {
			w.Log.Warn("the register tokens made on the server could not be read. Said once until it works.", "error", err)
			w.failed = true
		}
		return
	}
	w.failed = false
	for _, t := range made {
		if w.said[t.ID] {
			continue
		}
		w.said[t.ID] = true
		w.Log.Warn("a register token was made on the server, with connect-device", "token", t.ID, "purpose", t.Purpose, "user", t.Username, "made", t.CreatedAt, "ends", t.ExpiresAt)
	}
}
