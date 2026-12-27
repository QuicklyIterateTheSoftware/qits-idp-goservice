// Package downloadkeys holds the Ed25519 key that signs the download keys of
// the idp's register tokens (qits-5479): the key a request to the public host
// carries, which the public ingress checks before the idp is asked. It is
// qits-onboarding's package of the same name with the idp's table.
//
// The private key never goes into a log line or an answer: Key prints as a
// placeholder and holds it unexported.
package downloadkeys

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"qits.wohlben.eu/qits-idp-goservice/internal/store"
	"qits.wohlben.eu/qits-integrations-golib/db"
	"qits.wohlben.eu/qits-integrations-golib/downloadkey"
)

// Key is the signing key.
type Key struct{ priv ed25519.PrivateKey }

// NewKey is the key of seed.
func NewKey(seed []byte) (*Key, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("a signing key seed is %d bytes, not %d", len(seed), ed25519.SeedSize)
	}
	return &Key{priv: ed25519.NewKeyFromSeed(seed)}, nil
}

// Public is what the ingress verifies with.
func (k *Key) Public() ed25519.PublicKey { return k.priv.Public().(ed25519.PublicKey) }

// Issue signs a download key for id, valid until expiry.
func (k *Key) Issue(id [16]byte, expiry time.Time) string {
	return downloadkey.Issue(k.priv, id, expiry)
}

// String, GoString, LogValue and MarshalJSON keep the key out of whatever prints it.
func (k Key) String() string               { return "downloadkeys.Key(" + downloadkey.KID(k.Public()) + ")" }
func (k Key) GoString() string             { return k.String() }
func (k Key) LogValue() slog.Value         { return slog.StringValue(k.String()) }
func (k Key) MarshalJSON() ([]byte, error) { return []byte(`"` + k.String() + `"`), nil }

// Store reads the key when it is first needed, so that a key that cannot be read stops nothing but
// what needs it. The first task that needs one makes it.
type Store struct {
	pool *db.Pool
	mu   sync.Mutex
	key  *Key
}

func NewStore(pool *db.Pool) *Store { return &Store{pool: pool} }

// Key is the stored signing key. Of two tasks that make one at once, both read the one stored.
func (s *Store) Key(ctx context.Context) (*Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.key != nil {
		return s.key, nil
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, fmt.Errorf("the download signing key: %w", err)
	}
	q := store.New(s.pool)
	if err := q.InsertDownloadSigningKeyIfAbsent(ctx, seed); err != nil {
		return nil, fmt.Errorf("the download signing key could not be stored: %w", err)
	}
	stored, err := q.GetDownloadSigningKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("the download signing key could not be read: %w", err)
	}
	s.key, err = NewKey(stored)
	return s.key, err
}
