package domain

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"qits.wohlben.eu/qits-idp-goservice/internal/config"
	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/store"
	"qits.wohlben.eu/qits-integrations-golib/db"
)

const SigningAlgorithm = "RS256"

// ErrKeysUnread says that a JWT names a signing key this process does not hold, and that the database
// could not be asked for it. The JWT is not judged: it may well be valid.
var ErrKeysUnread = errors.New("the signing keys could not be read")

// LoadedKey is an in-memory parsed RSA key from idp_signing_key.
type LoadedKey struct {
	Kid       string
	Algorithm string
	Status    string
	Private   *rsa.PrivateKey
	Public    *rsa.PublicKey
	CreatedAt time.Time
	RetiredAt *time.Time
}

// SigningKeys manages the active RS256 signer and all published JWKS keys.
type SigningKeys struct {
	pool *db.Pool
	cfg  config.Config
	log  *slog.Logger

	mu        sync.RWMutex
	active    *LoadedKey
	published []*LoadedKey
	byKid     map[string]*LoadedKey
}

func NewSigningKeys(pool *db.Pool, cfg config.Config, log *slog.Logger) *SigningKeys {
	return &SigningKeys{
		pool:  pool,
		cfg:   cfg,
		log:   log,
		byKid: make(map[string]*LoadedKey),
	}
}

// EnsureLoaded loads all signing keys from Postgres and generates an initial
// ACTIVE RSA keypair if no ACTIVE key exists yet.
func (s *SigningKeys) EnsureLoaded(ctx context.Context) error {
	q := store.New(s.pool)
	rows, err := q.ListSigningKeys(ctx)
	if err != nil {
		return fmt.Errorf("list signing keys: %w", err)
	}
	hasActive := false
	for _, r := range rows {
		if r.Status == "ACTIVE" {
			hasActive = true
			break
		}
	}
	if !hasActive {
		kid, _, privPEM, pubPEM, err := idpcrypto.GenerateRSAKey(s.cfg.SigningKeyBits)
		if err != nil {
			return fmt.Errorf("generate RSA signing key: %w", err)
		}
		now := time.Now().UTC().Truncate(time.Microsecond)
		err = q.InsertSigningKey(ctx, store.InsertSigningKeyParams{
			Kid:           kid,
			Algorithm:     SigningAlgorithm,
			Status:        "ACTIVE",
			PrivateKeyPem: privPEM,
			PublicKeyPem:  pubPEM,
			CreatedAt:     pgtype.Timestamptz{Time: now, Valid: true},
			RetiredAt:     pgtype.Timestamptz{},
		})
		if err != nil {
			return fmt.Errorf("insert initial signing key: %w", err)
		}
		if s.log != nil {
			s.log.Info("generated initial active RS256 signing key", "kid", kid)
		}
		rows, err = q.ListSigningKeys(ctx)
		if err != nil {
			return fmt.Errorf("reload signing keys: %w", err)
		}
	}
	return s.installRows(rows)
}

// Reload refreshes the in-memory key cache from Postgres without generating a new key.
func (s *SigningKeys) Reload(ctx context.Context) error {
	rows, err := store.New(s.pool).ListSigningKeys(ctx)
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return s.EnsureLoaded(ctx)
	}
	return s.installRows(rows)
}

func (s *SigningKeys) installRows(rows []store.IdpSigningKey) error {
	var (
		active    *LoadedKey
		published = make([]*LoadedKey, 0, len(rows))
		byKid     = make(map[string]*LoadedKey, len(rows))
	)
	for _, r := range rows {
		priv, err := idpcrypto.ParsePKCS8PrivateKeyPEM(r.PrivateKeyPem)
		if err != nil {
			return fmt.Errorf("parse private key %s: %w", r.Kid, err)
		}
		pub, err := idpcrypto.ParsePKIXPublicKeyPEM(r.PublicKeyPem)
		if err != nil {
			return fmt.Errorf("parse public key %s: %w", r.Kid, err)
		}
		var retired *time.Time
		if r.RetiredAt.Valid {
			t := r.RetiredAt.Time.UTC()
			retired = &t
		}
		lk := &LoadedKey{
			Kid:       r.Kid,
			Algorithm: r.Algorithm,
			Status:    r.Status,
			Private:   priv,
			Public:    pub,
			CreatedAt: r.CreatedAt.Time.UTC(),
			RetiredAt: retired,
		}
		published = append(published, lk)
		byKid[lk.Kid] = lk
		if lk.Status == "ACTIVE" && active == nil {
			active = lk
		}
	}
	if active == nil {
		return errors.New("no active signing key found")
	}
	s.mu.Lock()
	s.active = active
	s.published = published
	s.byKid = byKid
	s.mu.Unlock()
	return nil
}

// Active returns the current active signing key.
func (s *SigningKeys) Active() *LoadedKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.active
}

// Published returns all published keys (newest first, active first).
func (s *SigningKeys) Published() []*LoadedKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*LoadedKey, len(s.published))
	copy(out, s.published)
	return out
}

// ByKid returns a published key by kid, reloading from Postgres on a miss
// so externally migrated keys become usable immediately. It is nil without an
// error when there is no such key, and ErrKeysUnread when that reload failed.
func (s *SigningKeys) ByKid(ctx context.Context, kid string) (*LoadedKey, error) {
	s.mu.RLock()
	k := s.byKid[kid]
	s.mu.RUnlock()
	if k != nil {
		return k, nil
	}
	err := s.Reload(ctx)
	s.mu.RLock()
	k = s.byKid[kid]
	s.mu.RUnlock()
	if k == nil && err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeysUnread, err)
	}
	return k, nil
}

// JWKS builds the JSON-serializable JWKS key list.
func (s *SigningKeys) JWKS() []idpcrypto.RSAJWK {
	keys := s.Published()
	out := make([]idpcrypto.RSAJWK, 0, len(keys))
	for _, k := range keys {
		out = append(out, idpcrypto.PublicKeyToJWK(k.Kid, k.Algorithm, k.Public))
	}
	return out
}

// VerifyJWT parses and validates a JWT signed by one of this IDP's published keys.
// Returns (claims, kidKnown, err). kidKnown is false when the JWT carries a kid
// that does not exist in our local key store (used by the cutover proxy to decide
// whether to forward to legacy Java qits-idp). An err that is ErrKeysUnread is no
// verdict on the JWT; every other one says it is invalid.
func (s *SigningKeys) VerifyJWT(ctx context.Context, rawToken string) (jwt.MapClaims, bool, error) {
	kidKnown := true
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
		jwt.WithIssuer(s.cfg.Issuer),
		jwt.WithAudience(idpcrypto.PlatformAudience),
		jwt.WithExpirationRequired(),
	)
	claims := jwt.MapClaims{}
	tok, err := parser.ParseWithClaims(rawToken, claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			kidKnown = false
			return nil, errors.New("missing kid header")
		}
		key, err := s.ByKid(ctx, kid)
		if err != nil {
			return nil, err
		}
		if key == nil {
			kidKnown = false
			return nil, fmt.Errorf("unknown signing key %s", kid)
		}
		return key.Public, nil
	})
	if err != nil || !tok.Valid {
		return nil, kidKnown, fmt.Errorf("invalid jwt: %w", err)
	}
	return claims, true, nil
}
