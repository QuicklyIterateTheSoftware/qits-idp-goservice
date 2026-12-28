package domain

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"qits.wohlben.eu/qits-idp-goservice/internal/config"
	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/store"
	"qits.wohlben.eu/qits-integrations-golib/db"
)

// OpenedSession is returned when creating a new browser session.
type OpenedSession struct {
	SessionID uuid.UUID
	Token     string
	Account   Account
	ExpiresAt time.Time
	DeviceID  *uuid.UUID
}

// LiveSession is returned when introspecting an active session token.
type LiveSession struct {
	SessionID uuid.UUID
	Account   Account
	ExpiresAt time.Time
	DeviceID  *uuid.UUID
}

// Sessions manages opaque browser session tokens (idp_session).
type Sessions struct {
	pool  *db.Pool
	users *Users
	ttl   time.Duration
}

func NewSessions(pool *db.Pool, users *Users, ttl time.Duration) *Sessions {
	return &Sessions{pool: pool, users: users, ttl: ttl}
}

// errSignInGone answers a sign-in whose user was deleted meanwhile like a wrong password.
var errSignInGone = idpcrypto.AuthInvalidCredentials("invalid credentials")

func (s *Sessions) Open(ctx context.Context, account Account, deviceID *uuid.UUID) (OpenedSession, error) {
	raw, err := idpcrypto.RandomCredential()
	if err != nil {
		return OpenedSession{}, err
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	exp := now.Add(s.ttl)
	var pgDev pgtype.UUID
	if deviceID != nil {
		pgDev = toPGUUID(*deviceID)
	}
	id := newUUID()
	err = withUser(ctx, s.pool, account.UserID, errSignInGone, func(q *store.Queries) error {
		_, err := q.InsertSession(ctx, store.InsertSessionParams{
			ID:        toPGUUID(id),
			TokenHash: idpcrypto.HashSecret(raw),
			UserID:    toPGUUID(account.UserID),
			CreatedAt: pgtype.Timestamptz{Time: now, Valid: true},
			ExpiresAt: pgtype.Timestamptz{Time: exp, Valid: true},
			DeviceID:  pgDev,
		})
		return err
	})
	if err != nil {
		return OpenedSession{}, err
	}
	return OpenedSession{
		SessionID: id,
		Token:     raw,
		Account:   account,
		ExpiresAt: exp,
		DeviceID:  deviceID,
	}, nil
}

// Introspect resolves a session token. Returns (session, tokenKnown, live, err).
func (s *Sessions) Introspect(ctx context.Context, rawToken string) (LiveSession, bool, bool, error) {
	if rawToken == "" {
		return LiveSession{}, false, false, nil
	}
	row, err := store.New(s.pool).GetSessionByHash(ctx, idpcrypto.HashSecret(rawToken))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return LiveSession{}, false, false, nil
		}
		return LiveSession{}, false, false, err
	}
	if row.RevokedAt.Valid || !row.ExpiresAt.Time.After(time.Now().UTC()) {
		return LiveSession{}, true, false, nil
	}
	acct, ok, err := s.users.ByID(ctx, fromPGUUID(row.UserID))
	if err != nil {
		return LiveSession{}, true, false, err
	}
	if !ok {
		return LiveSession{}, true, false, nil
	}
	var devID *uuid.UUID
	if row.DeviceID.Valid {
		d := fromPGUUID(row.DeviceID)
		devID = &d
	}
	return LiveSession{
		SessionID: fromPGUUID(row.ID),
		Account:   acct,
		ExpiresAt: row.ExpiresAt.Time.UTC(),
		DeviceID:  devID,
	}, true, true, nil
}

func (s *Sessions) Revoke(ctx context.Context, sessionID uuid.UUID) error {
	now := time.Now().UTC().Truncate(time.Microsecond)
	return store.New(s.pool).RevokeSession(ctx, store.RevokeSessionParams{
		ID:        toPGUUID(sessionID),
		RevokedAt: pgtype.Timestamptz{Time: now, Valid: true},
	})
}

// RememberedDevice is the view of a live remembered browser device.
type RememberedDevice struct {
	ID                uuid.UUID
	Label             string
	CreatedAt         time.Time
	LastUsedAt        time.Time
	ExpiresAt         time.Time
	AbsoluteExpiresAt time.Time
	Current           bool
}

// RememberedResult is returned when creating a remembered device alongside a session.
type RememberedResult struct {
	DeviceID          uuid.UUID
	Secret            string
	AbsoluteExpiresAt time.Time
	Session           OpenedSession
}

// ResumedResult is returned when resuming a session from a device cookie.
type ResumedResult struct {
	DeviceID          uuid.UUID
	NewSecret         *string // nil within 30s reuse grace
	AbsoluteExpiresAt time.Time
	Session           OpenedSession
}

// Devices manages idp_device and idp_device_secret with single-use rotation and replay revocation.
type Devices struct {
	pool        *db.Pool
	users       *Users
	sessionTTL  time.Duration
	idleTTL     time.Duration
	absoluteTTL time.Duration
	reuseGrace  time.Duration
	log         *slog.Logger
}

func NewDevices(pool *db.Pool, users *Users, cfg config.Config, log *slog.Logger) *Devices {
	return &Devices{
		pool:        pool,
		users:       users,
		sessionTTL:  cfg.SessionTTL,
		idleTTL:     cfg.DeviceIdleTTL,
		absoluteTTL: cfg.DeviceAbsoluteTTL,
		reuseGrace:  cfg.DeviceReuseGrace,
		log:         log,
	}
}

func (d *Devices) Remember(ctx context.Context, account Account, userAgent string) (RememberedResult, error) {
	devSecret, err := idpcrypto.RandomCredential()
	if err != nil {
		return RememberedResult{}, err
	}
	sessToken, err := idpcrypto.RandomCredential()
	if err != nil {
		return RememberedResult{}, err
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	absExp := now.Add(d.absoluteTTL)
	idleExp := now.Add(d.idleTTL)
	if idleExp.After(absExp) {
		idleExp = absExp
	}
	sessExp := now.Add(d.sessionTTL)
	label := idpcrypto.SanitizeDeviceLabel(userAgent)

	devID, sessID := newUUID(), newUUID()
	err = withUser(ctx, d.pool, account.UserID, errSignInGone, func(q *store.Queries) error {
		if _, err := q.InsertDevice(ctx, store.InsertDeviceParams{
			ID:                toPGUUID(devID),
			UserID:            toPGUUID(account.UserID),
			Label:             label,
			CreatedAt:         pgtype.Timestamptz{Time: now, Valid: true},
			LastUsedAt:        pgtype.Timestamptz{Time: now, Valid: true},
			ExpiresAt:         pgtype.Timestamptz{Time: idleExp, Valid: true},
			AbsoluteExpiresAt: pgtype.Timestamptz{Time: absExp, Valid: true},
		}); err != nil {
			return err
		}
		if err := q.InsertDeviceSecret(ctx, store.InsertDeviceSecretParams{
			TokenHash: idpcrypto.HashSecret(devSecret),
			DeviceID:  toPGUUID(devID),
			CreatedAt: pgtype.Timestamptz{Time: now, Valid: true},
		}); err != nil {
			return err
		}
		_, err := q.InsertSession(ctx, store.InsertSessionParams{
			ID:        toPGUUID(sessID),
			TokenHash: idpcrypto.HashSecret(sessToken),
			UserID:    toPGUUID(account.UserID),
			CreatedAt: pgtype.Timestamptz{Time: now, Valid: true},
			ExpiresAt: pgtype.Timestamptz{Time: sessExp, Valid: true},
			DeviceID:  toPGUUID(devID),
		})
		return err
	})
	if err != nil {
		return RememberedResult{}, err
	}

	return RememberedResult{
		DeviceID:          devID,
		Secret:            devSecret,
		AbsoluteExpiresAt: absExp,
		Session: OpenedSession{
			SessionID: sessID,
			Token:     sessToken,
			Account:   account,
			ExpiresAt: sessExp,
			DeviceID:  &devID,
		},
	}, nil
}

// Resume validates a remembered-device secret, rotates it (with 30s grace), or revokes on replay.
// Returns (result, secretKnown, ok, err).
func (d *Devices) Resume(ctx context.Context, rawSecret string) (ResumedResult, bool, bool, error) {
	if rawSecret == "" {
		return ResumedResult{}, false, false, nil
	}
	hash := idpcrypto.HashSecret(rawSecret)

	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return ResumedResult{}, false, false, err
	}
	defer tx.Rollback(ctx)
	q := store.New(d.pool).WithTx(tx)

	secRow, err := q.GetDeviceSecret(ctx, hash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ResumedResult{}, false, false, nil
		}
		return ResumedResult{}, false, false, err
	}

	devRow, err := q.GetDeviceForUpdate(ctx, secRow.DeviceID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ResumedResult{}, true, false, nil
		}
		return ResumedResult{}, true, false, err
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	if devRow.RevokedAt.Valid || !devRow.ExpiresAt.Time.After(now) || !devRow.AbsoluteExpiresAt.Time.After(now) {
		return ResumedResult{}, true, false, nil
	}

	// Re-read secret under device row lock so concurrent rotations are observed.
	secRow, err = q.GetDeviceSecret(ctx, hash)
	if err != nil {
		return ResumedResult{}, true, false, err
	}

	userID := fromPGUUID(devRow.UserID)
	userRow, err := q.GetUserByID(ctx, devRow.UserID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ResumedResult{}, true, false, nil
		}
		return ResumedResult{}, true, false, err
	}
	roles, err := d.users.rolesFor(ctx, q, userID)
	if err != nil {
		return ResumedResult{}, true, false, err
	}
	acct := Account{
		UserID:    userID,
		Username:  userRow.Username,
		Roles:     roles,
		CreatedAt: userRow.CreatedAt.Time.UTC(),
	}
	devID := fromPGUUID(devRow.ID)

	var newSecret *string
	if !secRow.SupersededAt.Valid {
		// Case A: Normal rotation
		if err := q.SupersedeDeviceSecret(ctx, store.SupersedeDeviceSecretParams{
			TokenHash:    hash,
			SupersededAt: pgtype.Timestamptz{Time: now, Valid: true},
		}); err != nil {
			return ResumedResult{}, true, false, err
		}
		rotated, err := idpcrypto.RandomCredential()
		if err != nil {
			return ResumedResult{}, true, false, err
		}
		if err := q.InsertDeviceSecret(ctx, store.InsertDeviceSecretParams{
			TokenHash: idpcrypto.HashSecret(rotated),
			DeviceID:  devRow.ID,
			CreatedAt: pgtype.Timestamptz{Time: now, Valid: true},
		}); err != nil {
			return ResumedResult{}, true, false, err
		}
		nextExp := now.Add(d.idleTTL)
		if nextExp.After(devRow.AbsoluteExpiresAt.Time) {
			nextExp = devRow.AbsoluteExpiresAt.Time
		}
		if err := q.TouchDevice(ctx, store.TouchDeviceParams{
			ID:         devRow.ID,
			LastUsedAt: pgtype.Timestamptz{Time: now, Valid: true},
			ExpiresAt:  pgtype.Timestamptz{Time: nextExp, Valid: true},
		}); err != nil {
			return ResumedResult{}, true, false, err
		}
		newSecret = &rotated
	} else {
		graceEnd := secRow.SupersededAt.Time.Add(d.reuseGrace)
		if !now.Before(graceEnd) {
			// Case C: Replay detected — revoke device & all its sessions and COMMIT!
			if err := q.RevokeDevice(ctx, store.RevokeDeviceParams{
				ID:        devRow.ID,
				RevokedAt: pgtype.Timestamptz{Time: now, Valid: true},
			}); err != nil {
				return ResumedResult{}, true, false, err
			}
			if err := q.RevokeSessionsByDevice(ctx, store.RevokeSessionsByDeviceParams{
				DeviceID:  devRow.ID,
				RevokedAt: pgtype.Timestamptz{Time: now, Valid: true},
			}); err != nil {
				return ResumedResult{}, true, false, err
			}
			if err := tx.Commit(ctx); err != nil {
				return ResumedResult{}, true, false, err
			}
			if d.log != nil {
				d.log.Warn("remembered device secret replay detected; device revoked", "deviceId", devID, "userId", userID)
			}
			return ResumedResult{}, true, false, nil
		}
		// Case B: Within reuse grace — open session without rotating cookie
	}

	sessToken, err := idpcrypto.RandomCredential()
	if err != nil {
		return ResumedResult{}, true, false, err
	}
	sessExp := now.Add(d.sessionTTL)
	sessID := newUUID()
	if _, err := q.InsertSession(ctx, store.InsertSessionParams{
		ID:        toPGUUID(sessID),
		TokenHash: idpcrypto.HashSecret(sessToken),
		UserID:    devRow.UserID,
		CreatedAt: pgtype.Timestamptz{Time: now, Valid: true},
		ExpiresAt: pgtype.Timestamptz{Time: sessExp, Valid: true},
		DeviceID:  devRow.ID,
	}); err != nil {
		return ResumedResult{}, true, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return ResumedResult{}, true, false, err
	}

	return ResumedResult{
		DeviceID:          devID,
		NewSecret:         newSecret,
		AbsoluteExpiresAt: devRow.AbsoluteExpiresAt.Time.UTC(),
		Session: OpenedSession{
			SessionID: sessID,
			Token:     sessToken,
			Account:   acct,
			ExpiresAt: sessExp,
			DeviceID:  &devID,
		},
	}, true, true, nil
}

func (d *Devices) ListLive(ctx context.Context, userID uuid.UUID, currentDeviceID *uuid.UUID) ([]RememberedDevice, error) {
	now := time.Now().UTC()
	rows, err := store.New(d.pool).ListLiveDevicesByUser(ctx, store.ListLiveDevicesByUserParams{
		UserID:    toPGUUID(userID),
		ExpiresAt: pgtype.Timestamptz{Time: now, Valid: true},
	})
	if err != nil {
		return nil, err
	}
	out := make([]RememberedDevice, 0, len(rows))
	for _, r := range rows {
		id := fromPGUUID(r.ID)
		out = append(out, RememberedDevice{
			ID:                id,
			Label:             r.Label,
			CreatedAt:         r.CreatedAt.Time.UTC(),
			LastUsedAt:        r.LastUsedAt.Time.UTC(),
			ExpiresAt:         r.ExpiresAt.Time.UTC(),
			AbsoluteExpiresAt: r.AbsoluteExpiresAt.Time.UTC(),
			Current:           currentDeviceID != nil && *currentDeviceID == id,
		})
	}
	return out, nil
}

func (d *Devices) DeviceIDForSecret(ctx context.Context, userID uuid.UUID, rawSecret string) (*uuid.UUID, error) {
	if rawSecret == "" {
		return nil, nil
	}
	q := store.New(d.pool)
	sec, err := q.GetDeviceSecret(ctx, idpcrypto.HashSecret(rawSecret))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	now := time.Now().UTC()
	rows, err := q.ListLiveDevicesByUser(ctx, store.ListLiveDevicesByUserParams{
		UserID:    toPGUUID(userID),
		ExpiresAt: pgtype.Timestamptz{Time: now, Valid: true},
	})
	if err != nil {
		return nil, err
	}
	target := fromPGUUID(sec.DeviceID)
	for _, r := range rows {
		if fromPGUUID(r.ID) == target {
			return &target, nil
		}
	}
	return nil, nil
}

func (d *Devices) Revoke(ctx context.Context, userID, deviceID uuid.UUID) (bool, error) {
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	q := store.New(d.pool).WithTx(tx)

	devRow, err := q.GetDeviceForUpdate(ctx, toPGUUID(deviceID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	if fromPGUUID(devRow.UserID) != userID || devRow.RevokedAt.Valid ||
		!devRow.ExpiresAt.Time.After(now) || !devRow.AbsoluteExpiresAt.Time.After(now) {
		return false, nil
	}
	if err := q.RevokeDevice(ctx, store.RevokeDeviceParams{
		ID:        devRow.ID,
		RevokedAt: pgtype.Timestamptz{Time: now, Valid: true},
	}); err != nil {
		return false, err
	}
	if err := q.RevokeSessionsByDevice(ctx, store.RevokeSessionsByDeviceParams{
		DeviceID:  devRow.ID,
		RevokedAt: pgtype.Timestamptz{Time: now, Valid: true},
	}); err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

func (d *Devices) RevokeBySecret(ctx context.Context, userID uuid.UUID, rawSecret string) error {
	if rawSecret == "" {
		return nil
	}
	sec, err := store.New(d.pool).GetDeviceSecret(ctx, idpcrypto.HashSecret(rawSecret))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}
	_, err = d.Revoke(ctx, userID, fromPGUUID(sec.DeviceID))
	return err
}

// RefreshGrant is returned from authorization code exchange or refresh token rotation.
type RefreshGrant struct {
	UserID           uuid.UUID
	Access           IssuedToken
	RefreshToken     string
	RefreshExpiresIn int64
}

// DeviceFamilyView is one row returned by GET /idp/api/devices (and /idp/api/workstations).
type DeviceFamilyView struct {
	ID        uuid.UUID
	ClientID  string
	Kind      string
	CreatedAt time.Time
	ExpiresAt time.Time
	RevokedAt *time.Time
	// PeerID is the network-access peer a qits-android family is bound to; nil for every other client.
	PeerID *uuid.UUID
}

// WorkstationCredentials manages PKCE authorization codes and rotating refresh-token families.
type WorkstationCredentials struct {
	pool   *db.Pool
	cfg    config.Config
	users  *Users
	tokens *TokenService
}

func NewWorkstationCredentials(pool *db.Pool, cfg config.Config, users *Users, tokens *TokenService) *WorkstationCredentials {
	return &WorkstationCredentials{pool: pool, cfg: cfg, users: users, tokens: tokens}
}

// mint reads the account over q and signs its access token. It runs inside the transaction that
// spends the code or refresh token, before anything is written: a failure rolls back and leaves
// that credential usable. It must take no connection but q's, which the caller holds with a row
// lock. found is false when the user is gone.
func (w *WorkstationCredentials) mint(ctx context.Context, q *store.Queries, pc config.PublicClient, userID uuid.UUID, peer pgtype.UUID) (issued IssuedToken, found bool, err error) {
	acct, found, err := w.users.byID(ctx, q, userID)
	if err != nil || !found {
		return IssuedToken{}, false, err
	}
	var peerID *uuid.UUID
	if peer.Valid {
		id := fromPGUUID(peer)
		peerID = &id
	}
	issued, err = w.tokens.forPublicClient(pc, acct.UserID, acct.Roles, peerID)
	return issued, true, err
}

// Authorize issues a PKCE authorization code. peerID binds the code (and the
// refresh family it is exchanged for) to a network-access peer: it is required
// for the qits-android client and refused for every other one. It answers
// ErrUserGone when the user was deleted meanwhile.
func (w *WorkstationCredentials) Authorize(ctx context.Context, pc config.PublicClient, userID uuid.UUID, redirectURI, codeChallenge string, peerID *uuid.UUID) (string, error) {
	if !idpcrypto.ValidCodeChallenge(codeChallenge) {
		return "", idpcrypto.InvalidRequest("invalid code_challenge")
	}
	if err := CheckPeerBinding(pc, peerID); err != nil {
		return "", err
	}
	var pgPeer pgtype.UUID
	if peerID != nil {
		pgPeer = toPGUUID(*peerID)
	}
	rawCode, err := idpcrypto.RandomCredential()
	if err != nil {
		return "", err
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	err = withUser(ctx, w.pool, userID, ErrUserGone, func(q *store.Queries) error {
		return q.InsertAuthorizationCode(ctx, store.InsertAuthorizationCodeParams{
			ID:            toPGUUID(newUUID()),
			CodeHash:      idpcrypto.HashSecret(rawCode),
			ClientID:      pc.ID,
			UserID:        toPGUUID(userID),
			RedirectUri:   redirectURI,
			CodeChallenge: codeChallenge,
			CreatedAt:     pgtype.Timestamptz{Time: now, Valid: true},
			ExpiresAt:     pgtype.Timestamptz{Time: now.Add(pc.CodeTTL), Valid: true},
			PeerID:        pgPeer,
		})
	})
	if err != nil {
		return "", err
	}
	return rawCode, nil
}

// CheckPeerBinding answers whether peerID suits pc: the qits-android client
// must name the peer the phone enrolled as, every other client must not.
func CheckPeerBinding(pc config.PublicClient, peerID *uuid.UUID) error {
	if pc.Kind == config.PublicClientAndroid {
		if peerID == nil || *peerID == uuid.Nil {
			return idpcrypto.InvalidRequest("peer_id is required for " + pc.ID)
		}
		return nil
	}
	if peerID != nil {
		return idpcrypto.InvalidRequest("peer_id is not accepted for " + pc.ID)
	}
	return nil
}

// familyExpiry is when a refresh token issued at now expires, and the family's
// absolute expiry (invalid when the family has none). A qits-android family
// lives like a remembered browser device: DeviceIdleTTL after its last
// rotation, and never past DeviceAbsoluteTTL after its first issue. Every
// other family gets RefreshTokenTTL per rotation and no absolute bound.
func (w *WorkstationCredentials) familyExpiry(pc config.PublicClient, now time.Time, absolute pgtype.Timestamptz) (time.Time, pgtype.Timestamptz) {
	if pc.Kind != config.PublicClientAndroid {
		return now.Add(w.cfg.RefreshTokenTTL), pgtype.Timestamptz{}
	}
	if !absolute.Valid {
		absolute = pgtype.Timestamptz{Time: now.Add(w.cfg.DeviceAbsoluteTTL), Valid: true}
	}
	exp := now.Add(w.cfg.DeviceIdleTTL)
	if exp.After(absolute.Time) {
		exp = absolute.Time
	}
	return exp, absolute
}

// ExchangeCode validates and consumes an authorization code, mints the access token and creates a
// new refresh token family, all or nothing. The code of a user who is gone is consumed and refused.
// Returns (grant, codeKnown, err).
func (w *WorkstationCredentials) ExchangeCode(ctx context.Context, pc config.PublicClient, rawCode, redirectURI, codeVerifier string) (RefreshGrant, bool, error) {
	if rawCode == "" || redirectURI == "" || !idpcrypto.ValidCodeVerifier(codeVerifier) {
		return RefreshGrant{}, true, idpcrypto.InvalidGrant("invalid authorization code grant parameters")
	}

	tx, err := w.pool.Begin(ctx)
	if err != nil {
		return RefreshGrant{}, true, err
	}
	defer tx.Rollback(ctx)
	q := store.New(w.pool).WithTx(tx)

	row, err := q.GetAuthorizationCodeByHashForUpdate(ctx, idpcrypto.HashSecret(rawCode))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return RefreshGrant{}, false, idpcrypto.InvalidGrant("invalid authorization code")
		}
		return RefreshGrant{}, true, err
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	if row.ClientID != pc.ID || row.ConsumedAt.Valid || !row.ExpiresAt.Time.After(now) ||
		row.RedirectUri != redirectURI || !idpcrypto.VerifyPKCES256(codeVerifier, row.CodeChallenge) {
		return RefreshGrant{}, true, idpcrypto.InvalidGrant("invalid authorization code")
	}

	issued, found, err := w.mint(ctx, q, pc, fromPGUUID(row.UserID), row.PeerID)
	if err != nil {
		return RefreshGrant{}, true, err
	}
	if err := q.ConsumeAuthorizationCode(ctx, store.ConsumeAuthorizationCodeParams{
		ID:         row.ID,
		ConsumedAt: pgtype.Timestamptz{Time: now, Valid: true},
	}); err != nil {
		return RefreshGrant{}, true, err
	}
	if !found {
		if err := tx.Commit(ctx); err != nil {
			return RefreshGrant{}, true, err
		}
		return RefreshGrant{}, true, idpcrypto.InvalidGrant("user no longer exists")
	}

	rawRefresh, err := idpcrypto.RandomCredential()
	if err != nil {
		return RefreshGrant{}, true, err
	}
	familyID := newUUID()
	refreshExp, absolute := w.familyExpiry(pc, now, pgtype.Timestamptz{})
	if err := q.InsertRefreshToken(ctx, store.InsertRefreshTokenParams{
		ID:                toPGUUID(newUUID()),
		FamilyID:          toPGUUID(familyID),
		ClientID:          pc.ID,
		TokenHash:         idpcrypto.HashSecret(rawRefresh),
		UserID:            row.UserID,
		CreatedAt:         pgtype.Timestamptz{Time: now, Valid: true},
		ExpiresAt:         pgtype.Timestamptz{Time: refreshExp, Valid: true},
		AbsoluteExpiresAt: absolute,
		PeerID:            row.PeerID,
	}); err != nil {
		return RefreshGrant{}, true, err
	}

	if err := tx.Commit(ctx); err != nil {
		return RefreshGrant{}, true, err
	}
	return RefreshGrant{
		UserID:           fromPGUUID(row.UserID),
		Access:           issued,
		RefreshToken:     rawRefresh,
		RefreshExpiresIn: int64(refreshExp.Sub(now).Seconds()),
	}, true, nil
}

// Refresh rotates a refresh token and mints the access token, both or neither, or revokes the
// entire family on replay. The token of a user who is gone is spent and refused. A revocation that
// failed is an error, no refusal: the token stays refused, and its next use revokes again.
// Returns (grant, tokenKnown, err).
func (w *WorkstationCredentials) Refresh(ctx context.Context, pc config.PublicClient, rawRefresh string) (RefreshGrant, bool, error) {
	if rawRefresh == "" {
		return RefreshGrant{}, false, idpcrypto.InvalidGrant("missing refresh_token")
	}

	var replayFamily *RevokedFamily
	grant, known, err := func() (RefreshGrant, bool, error) {
		tx, err := w.pool.Begin(ctx)
		if err != nil {
			return RefreshGrant{}, true, err
		}
		defer tx.Rollback(ctx)
		q := store.New(w.pool).WithTx(tx)

		row, err := q.GetRefreshTokenByHashForUpdate(ctx, idpcrypto.HashSecret(rawRefresh))
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return RefreshGrant{}, false, idpcrypto.InvalidGrant("invalid refresh token")
			}
			return RefreshGrant{}, true, err
		}
		// Mismatched public client is NOT treated as replay.
		if row.ClientID != pc.ID {
			return RefreshGrant{}, true, idpcrypto.InvalidGrant("invalid refresh token")
		}
		now := time.Now().UTC().Truncate(time.Microsecond)
		if row.UsedAt.Valid || row.RevokedAt.Valid || !row.ExpiresAt.Time.After(now) ||
			(row.AbsoluteExpiresAt.Valid && !row.AbsoluteExpiresAt.Time.After(now)) {
			replayFamily = &RevokedFamily{FamilyID: fromPGUUID(row.FamilyID), UserID: fromPGUUID(row.UserID)}
			return RefreshGrant{}, true, nil
		}

		issued, found, err := w.mint(ctx, q, pc, fromPGUUID(row.UserID), row.PeerID)
		if err != nil {
			return RefreshGrant{}, true, err
		}
		if err := q.MarkRefreshTokenUsed(ctx, store.MarkRefreshTokenUsedParams{
			ID:     row.ID,
			UsedAt: pgtype.Timestamptz{Time: now, Valid: true},
		}); err != nil {
			return RefreshGrant{}, true, err
		}
		if !found {
			if err := tx.Commit(ctx); err != nil {
				return RefreshGrant{}, true, err
			}
			return RefreshGrant{}, true, idpcrypto.InvalidGrant("user no longer exists")
		}

		nextRefresh, err := idpcrypto.RandomCredential()
		if err != nil {
			return RefreshGrant{}, true, err
		}
		refreshExp, absolute := w.familyExpiry(pc, now, row.AbsoluteExpiresAt)
		if err := q.InsertRefreshToken(ctx, store.InsertRefreshTokenParams{
			ID:                toPGUUID(newUUID()),
			FamilyID:          row.FamilyID,
			ClientID:          pc.ID,
			TokenHash:         idpcrypto.HashSecret(nextRefresh),
			UserID:            row.UserID,
			CreatedAt:         pgtype.Timestamptz{Time: now, Valid: true},
			ExpiresAt:         pgtype.Timestamptz{Time: refreshExp, Valid: true},
			AbsoluteExpiresAt: absolute,
			PeerID:            row.PeerID,
		}); err != nil {
			return RefreshGrant{}, true, err
		}
		if err := tx.Commit(ctx); err != nil {
			return RefreshGrant{}, true, err
		}
		return RefreshGrant{
			UserID:           fromPGUUID(row.UserID),
			Access:           issued,
			RefreshToken:     nextRefresh,
			RefreshExpiresIn: int64(refreshExp.Sub(now).Seconds()),
		}, true, nil
	}()

	if replayFamily != nil {
		// Revoke entire family in a separate transaction so the revocation persists.
		if err := w.endFamily(ctx, replayFamily.UserID, replayFamily.FamilyID); err != nil {
			return RefreshGrant{}, true, fmt.Errorf("revoke the family of a reused or expired refresh token: %w", err)
		}
		return RefreshGrant{}, true, idpcrypto.InvalidGrant("refresh token reused or expired")
	}
	return grant, known, err
}

func (w *WorkstationCredentials) List(ctx context.Context, userID uuid.UUID) ([]DeviceFamilyView, error) {
	rows, err := store.New(w.pool).ListRefreshTokensByUser(ctx, toPGUUID(userID))
	if err != nil {
		return nil, err
	}
	newest := make(map[uuid.UUID]store.IdpWorkstationRefreshToken)
	for _, r := range rows {
		fid := fromPGUUID(r.FamilyID)
		prev, ok := newest[fid]
		if !ok || r.CreatedAt.Time.After(prev.CreatedAt.Time) {
			newest[fid] = r
		}
	}
	out := make([]DeviceFamilyView, 0, len(newest))
	for fid, r := range newest {
		kind := "unknown"
		if pc, ok := w.cfg.PublicClientByID(r.ClientID); ok {
			kind = string(pc.Kind)
		}
		var rev *time.Time
		if r.RevokedAt.Valid {
			t := r.RevokedAt.Time.UTC()
			rev = &t
		}
		var peer *uuid.UUID
		if r.PeerID.Valid {
			p := fromPGUUID(r.PeerID)
			peer = &p
		}
		out = append(out, DeviceFamilyView{
			ID:        fid,
			ClientID:  r.ClientID,
			Kind:      kind,
			CreatedAt: r.CreatedAt.Time.UTC(),
			ExpiresAt: r.ExpiresAt.Time.UTC(),
			RevokedAt: rev,
			PeerID:    peer,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (w *WorkstationCredentials) Revoke(ctx context.Context, userID, familyID uuid.UUID) (bool, error) {
	rows, err := store.New(w.pool).ListRefreshTokensByFamilyAndUser(ctx, store.ListRefreshTokensByFamilyAndUserParams{
		FamilyID: toPGUUID(familyID),
		UserID:   toPGUUID(userID),
	})
	if err != nil {
		return false, err
	}
	if len(rows) == 0 {
		return false, nil
	}
	return true, w.endFamily(ctx, userID, familyID)
}

// endFamily ends one sign-in of user.
func (w *WorkstationCredentials) endFamily(ctx context.Context, user, family uuid.UUID) error {
	return withUser(ctx, w.pool, user, nil, func(q *store.Queries) error { return revokeFamily(ctx, q, family) })
}

// ErrUserGone says that the user was deleted meanwhile.
var ErrUserGone = errors.New("the user is gone")

// withUser runs do in a transaction that has locked the user first: Users.Delete has the order. Whoever adds a row for
// a user does it here, so that the deletion either sees the row or is over (qits-5639). When the user is gone, do does
// not run and the answer is gone; nil suits one that only ends something.
func withUser(ctx context.Context, pool *db.Pool, user uuid.UUID, gone error, do func(q *store.Queries) error) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	q := store.New(tx)
	if _, err := q.LockUser(ctx, toPGUUID(user)); errors.Is(err, pgx.ErrNoRows) {
		return gone
	} else if err != nil {
		return err
	}
	if err := do(q); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// revokeFamily also ends the token of a refresh that is under way.
func revokeFamily(ctx context.Context, q *store.Queries, family uuid.UUID) error {
	now := time.Now().UTC().Truncate(time.Microsecond)
	return untilNone(func() (int64, error) {
		return q.RevokeRefreshTokenFamily(ctx, store.RevokeRefreshTokenFamilyParams{
			FamilyID: toPGUUID(family), RevokedAt: pgtype.Timestamptz{Time: now, Valid: true},
		})
	})
}

// untilNone repeats a statement that ends refresh tokens until it finds none. One that waited for a refresh does not
// see the token which that made; the next one does. A refresh holds the token it spends until it commits, so when none
// is left, none is under way.
func untilNone(end func() (int64, error)) error {
	for {
		if n, err := end(); err != nil || n == 0 {
			return err
		}
	}
}

// RevokedFamily names one refresh family RevokeByPeer ended.
type RevokedFamily struct {
	FamilyID uuid.UUID
	UserID   uuid.UUID
	Phone    uuid.UUID // the device it is bound to
}

// RevokeByPeer revokes every live refresh family bound to peerID, each by the
// same path as DELETE /idp/api/devices/{familyId} (Revoke). It is what
// qits-network-access' PeerRevoked means to the idp: the phone that peer was
// is no longer trusted, so its session ends. Repeating it is harmless.
func (w *WorkstationCredentials) RevokeByPeer(ctx context.Context, peerID uuid.UUID) ([]RevokedFamily, error) {
	users, err := w.UsersOfPeer(ctx, peerID)
	if err != nil {
		return nil, err
	}
	return w.phoneRemoved(ctx, peerID, users)
}

// phoneRemoved ends the sign-ins of users on phone, also one that is under way, and the links they made on it, also
// before they signed out there. Each user is one transaction, so that a repeated event finds either all to do or none.
func (w *WorkstationCredentials) phoneRemoved(ctx context.Context, phone uuid.UUID, users []uuid.UUID) ([]RevokedFamily, error) {
	var out []RevokedFamily
	for _, user := range users {
		var ended []RevokedFamily
		err := withUser(ctx, w.pool, user, nil, func(q *store.Queries) error {
			now := pgtype.Timestamptz{Time: time.Now().UTC().Truncate(time.Microsecond), Valid: true}
			if err := q.EndCodesOnPhone(ctx, store.EndCodesOnPhoneParams{Now: now, UserID: toPGUUID(user), PeerID: toPGUUID(phone)}); err != nil {
				return err
			}
			families, err := familiesOn(ctx, q, phone)
			if err != nil {
				return err
			}
			for _, f := range families {
				if f.UserID != user {
					continue
				}
				if err := revokeFamily(ctx, q, f.FamilyID); err != nil {
					return err
				}
				ended = append(ended, f)
			}
			return endLinks(ctx, q, phone, user)
		})
		if err != nil {
			return out, err
		}
		out = append(out, ended...)
	}
	return out, nil
}

// endLinks ends the open tokens that user made on phone.
func endLinks(ctx context.Context, q *store.Queries, phone, user uuid.UUID) error {
	by := "device:" + phone.String()
	_, err := q.RevokeTokensMadeOn(ctx, store.RevokeTokensMadeOnParams{RevokedBy: &by, MadeOn: toPGUUID(phone), MintedBy: "user:" + user.String()})
	return err
}

// familiesOf are the live refresh families bound to a device.
func (w *WorkstationCredentials) familiesOf(ctx context.Context, peerID uuid.UUID) ([]RevokedFamily, error) {
	return familiesOn(ctx, store.New(w.pool), peerID)
}

func familiesOn(ctx context.Context, q *store.Queries, peerID uuid.UUID) ([]RevokedFamily, error) {
	rows, err := q.ListRefreshFamiliesByPeer(ctx, toPGUUID(peerID))
	if err != nil {
		return nil, err
	}
	out := make([]RevokedFamily, 0, len(rows))
	for _, r := range rows {
		out = append(out, RevokedFamily{FamilyID: fromPGUUID(r.FamilyID), UserID: fromPGUUID(r.UserID), Phone: peerID})
	}
	return out, nil
}

// revokeAll ends sign-ins on phones that are gone, with the open tokens that were made on them: a link from a lost
// phone must let nobody in. It answers those it ended.
func (w *WorkstationCredentials) revokeAll(ctx context.Context, families []RevokedFamily) ([]RevokedFamily, error) {
	out := make([]RevokedFamily, 0, len(families))
	for _, fam := range families {
		// One transaction, so that a repeated look finds either both to do or none.
		err := withUser(ctx, w.pool, fam.UserID, nil, func(q *store.Queries) error {
			if err := revokeFamily(ctx, q, fam.FamilyID); err != nil {
				return err
			}
			return endLinks(ctx, q, fam.Phone, fam.UserID)
		})
		if err != nil {
			return out, err
		}
		out = append(out, fam)
	}
	return out, nil
}
