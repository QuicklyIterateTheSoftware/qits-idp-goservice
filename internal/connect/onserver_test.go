package connect_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-idp-goservice/internal/connect"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
)

// Each token made on the server is said once by a task, and one that a person or a client made is not.
func TestWhatIsMadeOnTheServerIsInTheLogOnce(t *testing.T) {
	b := newBench(t)
	var logs bytes.Buffer
	w := &connect.ServerWatch{Tokens: b.RegisterTokens, Log: slog.New(slog.NewTextHandler(&logs, nil))}
	b.invitation()
	w.Look(t.Context())
	if logs.Len() != 0 {
		t.Errorf("said %s", &logs)
	}
	for n := 1; n <= 2; n++ {
		m, err := b.RegisterTokens.MintConnecting(t.Context(), domain.MintedOnServer, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		w.Look(t.Context())
		w.Look(t.Context())
		if strings.Count(logs.String(), "level=WARN") != n || !strings.Contains(logs.String(), m.ID.String()) || strings.Contains(logs.String(), m.Token) {
			t.Errorf("after %d: %s", n, &logs)
		}
	}
}

type unreadable struct{}

func (unreadable) MadeOnServer(context.Context, time.Time) ([]domain.ServerToken, error) {
	return nil, errors.New("away")
}

func TestAServerWatchWithoutItsDatabaseSaysItOnce(t *testing.T) {
	var logs bytes.Buffer
	w := &connect.ServerWatch{Tokens: unreadable{}, Log: slog.New(slog.NewTextHandler(&logs, nil))}
	w.Look(t.Context())
	w.Look(t.Context())
	if strings.Count(logs.String(), "level=WARN") != 1 {
		t.Errorf("said %s", &logs)
	}
}
