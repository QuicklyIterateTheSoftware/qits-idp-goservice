package domain

import (
	"context"
	"errors"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"qits.wohlben.eu/qits-eventstream-golib"
	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/store"
	"qits.wohlben.eu/qits-integrations-golib/db"
)

// BootstrapRoles are granted to every newly registered user.
var BootstrapRoles = []string{idpcrypto.RoleAdmin}

// EventPublisher matches eventstream.Bus.Publish.
type EventPublisher interface {
	Publish(ctx context.Context, ev eventstream.Event) (string, error)
}

// EventUserDeleted is the one event this service publishes.
const EventUserDeleted = "UserDeleted"

// keepUserDeleted is how long qits-events keeps it. The publisher decides: the events consumers
// rebuild their state from are for good, as this one is (qits-network-access replays it), and
// every other one is kept at least 8 days, as waits read 7 days back (qits-5391).
var keepUserDeleted = eventstream.KeepForever

// Account is a loaded user with sorted roles.
type Account struct {
	UserID    uuid.UUID
	Username  string
	Roles     []string
	CreatedAt time.Time
}

// HasRole reports whether the account holds role.
func (a Account) HasRole(role string) bool {
	for _, r := range a.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// PasskeyRecord is a stored WebAuthn credential.
type PasskeyRecord struct {
	CredentialID       string
	UserID             uuid.UUID
	AAGUID             uuid.UUID
	PublicKeySPKI      []byte
	PublicKeyAlgorithm int64
	Counter            int64
	CreatedAt          time.Time
}

// NewPasskey carries verified attestation fields to persist.
type NewPasskey struct {
	CredentialID       string
	AAGUID             uuid.UUID
	PublicKeySPKI      []byte
	PublicKeyAlgorithm int64
	Counter            int64
}

// RegisterTokenMint is returned when an admin mints an invite token.
type RegisterTokenMint struct {
	ID        uuid.UUID
	Token     string
	CreatedAt time.Time
}

// RegisterTokenRecord is what may be read back about a register token by id
// (qits-4230): never the token, never its hash. ConsumedAt and CreatedUserID
// are nil until the token is spent (CreatedUserID also once that user is
// deleted).
type RegisterTokenRecord struct {
	ID            uuid.UUID
	CreatedAt     time.Time
	ConsumedAt    *time.Time
	CreatedUserID *uuid.UUID
}

// RegistrationResult is returned by Registrations.WithToken.
type RegistrationResult struct {
	Account           Account
	SessionToken      string
	SessionExpiresAt  time.Time
	GeneratedPassword *string
}

// Users manages idp_user, idp_user_role, idp_webauthn_credential, and UserDeleted events.
type Users struct {
	pool      *db.Pool
	publisher EventPublisher
	log       *slog.Logger
}

func NewUsers(pool *db.Pool, publisher EventPublisher, log *slog.Logger) *Users {
	return &Users{pool: pool, publisher: publisher, log: log}
}

func ValidateUsername(raw string) (string, error) {
	u := strings.TrimSpace(raw)
	if u == "" || len(u) > 128 || idpcrypto.HasISOControl(u) {
		return "", idpcrypto.AuthInvalidRequest("invalid username")
	}
	return u, nil
}

func (u *Users) ByID(ctx context.Context, userID uuid.UUID) (Account, bool, error) {
	return u.byID(ctx, store.New(u.pool), userID)
}

// byID is ByID over q, for a caller that already holds a transaction.
func (u *Users) byID(ctx context.Context, q *store.Queries, userID uuid.UUID) (Account, bool, error) {
	row, err := q.GetUserByID(ctx, toPGUUID(userID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Account{}, false, nil
		}
		return Account{}, false, err
	}
	roles, err := u.rolesFor(ctx, q, userID)
	if err != nil {
		return Account{}, false, err
	}
	return Account{
		UserID:    fromPGUUID(row.ID),
		Username:  row.Username,
		Roles:     roles,
		CreatedAt: row.CreatedAt.Time.UTC(),
	}, true, nil
}

func (u *Users) ByUsername(ctx context.Context, username string) (Account, bool, error) {
	q := store.New(u.pool)
	row, err := q.GetUserByUsername(ctx, username)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Account{}, false, nil
		}
		return Account{}, false, err
	}
	uid := fromPGUUID(row.ID)
	roles, err := u.rolesFor(ctx, q, uid)
	if err != nil {
		return Account{}, false, err
	}
	return Account{
		UserID:    uid,
		Username:  row.Username,
		Roles:     roles,
		CreatedAt: row.CreatedAt.Time.UTC(),
	}, true, nil
}

func (u *Users) rolesFor(ctx context.Context, q *store.Queries, userID uuid.UUID) ([]string, error) {
	roles, err := q.ListUserRoles(ctx, toPGUUID(userID))
	if err != nil {
		return nil, err
	}
	sort.Strings(roles)
	if roles == nil {
		roles = []string{}
	}
	return roles, nil
}

// AuthenticatePassword verifies username + password. Returns (account, userKnown, ok, err).
func (u *Users) AuthenticatePassword(ctx context.Context, username, password string) (Account, bool, bool, error) {
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return Account{}, false, false, nil
	}
	q := store.New(u.pool)
	row, err := q.GetUserByUsername(ctx, username)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Account{}, false, false, nil
		}
		return Account{}, false, false, err
	}
	if row.PasswordHash == nil || !idpcrypto.VerifyPassword(*row.PasswordHash, password) {
		return Account{}, true, false, nil
	}
	uid := fromPGUUID(row.ID)
	roles, err := u.rolesFor(ctx, q, uid)
	if err != nil {
		return Account{}, true, false, err
	}
	return Account{
		UserID:    uid,
		Username:  row.Username,
		Roles:     roles,
		CreatedAt: row.CreatedAt.Time.UTC(),
	}, true, true, nil
}

func (u *Users) SetPassword(ctx context.Context, userID uuid.UUID, password string) error {
	if password == "" {
		return idpcrypto.AuthInvalidRequest("password must not be empty")
	}
	hash, err := idpcrypto.HashPassword(password)
	if err != nil {
		return err
	}
	n, err := store.New(u.pool).UpdateUserPassword(ctx, store.UpdateUserPasswordParams{
		ID:           toPGUUID(userID),
		PasswordHash: &hash,
	})
	if err != nil {
		return err
	}
	if n == 0 {
		return idpcrypto.AuthInvalidCredentials("session user not found")
	}
	return nil
}

func (u *Users) List(ctx context.Context) ([]Account, error) {
	q := store.New(u.pool)
	users, err := q.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	roleRows, err := q.ListAllUserRoles(ctx)
	if err != nil {
		return nil, err
	}
	byUser := make(map[uuid.UUID][]string, len(users))
	for _, rr := range roleRows {
		uid := fromPGUUID(rr.UserID)
		byUser[uid] = append(byUser[uid], rr.Role)
	}
	out := make([]Account, 0, len(users))
	for _, row := range users {
		uid := fromPGUUID(row.ID)
		roles := byUser[uid]
		sort.Strings(roles)
		if roles == nil {
			roles = []string{}
		}
		out = append(out, Account{
			UserID:    uid,
			Username:  row.Username,
			Roles:     roles,
			CreatedAt: row.CreatedAt.Time.UTC(),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out, nil
}

// Delete removes a user and all child records in strict FK order, then emits UserDeleted.
func (u *Users) Delete(ctx context.Context, username string, selfUserID *uuid.UUID) error {
	tx, err := u.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	q := store.New(u.pool).WithTx(tx)

	row, err := q.GetUserByUsername(ctx, username)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return idpcrypto.NotFound("no such user")
		}
		return err
	}
	uid := fromPGUUID(row.ID)
	if selfUserID != nil && *selfUserID == uid {
		return idpcrypto.Conflict("an admin cannot delete themselves")
	}
	pgUID := toPGUUID(uid)

	if err := q.DetachRegisterTokensForUser(ctx, pgUID); err != nil {
		return err
	}
	if err := q.DeleteSessionsByUser(ctx, pgUID); err != nil {
		return err
	}
	if err := q.DeleteDevicesByUser(ctx, pgUID); err != nil {
		return err
	}
	if err := q.DeleteAuthorizationCodesByUser(ctx, pgUID); err != nil {
		return err
	}
	if err := q.DeleteRefreshTokensByUser(ctx, pgUID); err != nil {
		return err
	}
	if err := q.DeleteWebAuthnCredentialsByUser(ctx, pgUID); err != nil {
		return err
	}
	if err := q.DeleteUserRoles(ctx, pgUID); err != nil {
		return err
	}
	if _, err := q.DeleteUser(ctx, pgUID); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}

	if u.publisher != nil {
		if _, pubErr := u.publisher.Publish(ctx, eventstream.Event{
			Name: EventUserDeleted,
			Keep: keepUserDeleted,
			Payload: struct {
				UserID   string `json:"userId"`
				Username string `json:"username"`
			}{
				UserID:   uid.String(),
				Username: row.Username,
			},
		}); pubErr != nil && u.log != nil {
			u.log.Warn("failed to publish UserDeleted event", "userId", uid, "error", pubErr)
		}
	}
	return nil
}

// Passkey operations

func (u *Users) AddPasskey(ctx context.Context, userID uuid.UUID, pk NewPasskey) error {
	now := time.Now().UTC().Truncate(time.Microsecond)
	err := store.New(u.pool).InsertWebAuthnCredential(ctx, store.InsertWebAuthnCredentialParams{
		CredentialID:       pk.CredentialID,
		UserID:             toPGUUID(userID),
		Aaguid:             toPGUUID(pk.AAGUID),
		PublicKey:          pk.PublicKeySPKI,
		PublicKeyAlgorithm: pk.PublicKeyAlgorithm,
		Counter:            pk.Counter,
		CreatedAt:          pgtype.Timestamptz{Time: now, Valid: true},
	})
	if err != nil && isUniqueViolation(err) {
		return idpcrypto.AuthInvalidRequest("passkey credential already registered")
	}
	return err
}

func (u *Users) GetPasskey(ctx context.Context, credentialID string) (PasskeyRecord, bool, error) {
	if !storable(credentialID) {
		return PasskeyRecord{}, false, nil
	}
	row, err := store.New(u.pool).GetWebAuthnCredential(ctx, credentialID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PasskeyRecord{}, false, nil
		}
		return PasskeyRecord{}, false, err
	}
	return toPasskeyRecord(row), true, nil
}

func (u *Users) ListPasskeys(ctx context.Context, userID uuid.UUID) ([]PasskeyRecord, error) {
	rows, err := store.New(u.pool).ListWebAuthnCredentialsByUser(ctx, toPGUUID(userID))
	if err != nil {
		return nil, err
	}
	out := make([]PasskeyRecord, 0, len(rows))
	for _, r := range rows {
		out = append(out, toPasskeyRecord(r))
	}
	return out, nil
}

func (u *Users) RecordPasskeyCounter(ctx context.Context, credentialID string, counter int64) error {
	return store.New(u.pool).UpdateWebAuthnCredentialCounter(ctx, store.UpdateWebAuthnCredentialCounterParams{
		CredentialID: credentialID,
		Counter:      counter,
	})
}

func (u *Users) RemovePasskey(ctx context.Context, userID uuid.UUID, credentialID string) error {
	tx, err := u.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	q := store.New(u.pool).WithTx(tx)

	userRow, err := q.GetUserByIDForUpdate(ctx, toPGUUID(userID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return idpcrypto.NotFound("passkey not found")
		}
		return err
	}
	cred, err := q.GetWebAuthnCredential(ctx, credentialID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return idpcrypto.NotFound("passkey not found")
		}
		return err
	}
	if fromPGUUID(cred.UserID) != userID {
		return idpcrypto.NotFound("passkey not found")
	}
	count, err := q.CountWebAuthnCredentialsByUser(ctx, toPGUUID(userID))
	if err != nil {
		return err
	}
	if userRow.PasswordHash == nil && count <= 1 {
		return idpcrypto.Conflict("this is the account's only way to sign in: set a password or add another passkey first")
	}
	n, err := q.DeleteWebAuthnCredential(ctx, store.DeleteWebAuthnCredentialParams{
		CredentialID: credentialID,
		UserID:       toPGUUID(userID),
	})
	if err != nil {
		return err
	}
	if n == 0 {
		return idpcrypto.NotFound("passkey not found")
	}
	return tx.Commit(ctx)
}

func toPasskeyRecord(r store.IdpWebauthnCredential) PasskeyRecord {
	return PasskeyRecord{
		CredentialID:       r.CredentialID,
		UserID:             fromPGUUID(r.UserID),
		AAGUID:             fromPGUUID(r.Aaguid),
		PublicKeySPKI:      r.PublicKey,
		PublicKeyAlgorithm: r.PublicKeyAlgorithm,
		Counter:            r.Counter,
		CreatedAt:          r.CreatedAt.Time.UTC(),
	}
}

// RegisterTokens manages invite/register tokens.
type RegisterTokens struct {
	pool *db.Pool
}

func NewRegisterTokens(pool *db.Pool) *RegisterTokens {
	return &RegisterTokens{pool: pool}
}

func (r *RegisterTokens) Mint(ctx context.Context, mintedBy string) (RegisterTokenMint, error) {
	raw, err := idpcrypto.RandomCredential()
	if err != nil {
		return RegisterTokenMint{}, err
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	row, err := store.New(r.pool).InsertRegisterToken(ctx, store.InsertRegisterTokenParams{
		ID:        toPGUUID(newUUID()),
		TokenHash: idpcrypto.HashSecret(raw),
		MintedBy:  mintedBy,
		CreatedAt: pgtype.Timestamptz{Time: now, Valid: true},
	})
	if err != nil {
		return RegisterTokenMint{}, err
	}
	return RegisterTokenMint{
		ID:        fromPGUUID(row.ID),
		Token:     raw,
		CreatedAt: row.CreatedAt.Time.UTC(),
	}, nil
}

// ByID reads one register token's record; (_, false, nil) when none has id.
func (r *RegisterTokens) ByID(ctx context.Context, id uuid.UUID) (RegisterTokenRecord, bool, error) {
	row, err := store.New(r.pool).GetRegisterTokenByID(ctx, toPGUUID(id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return RegisterTokenRecord{}, false, nil
		}
		return RegisterTokenRecord{}, false, err
	}
	rec := RegisterTokenRecord{
		ID:        fromPGUUID(row.ID),
		CreatedAt: row.CreatedAt.Time.UTC(),
	}
	if row.ConsumedAt.Valid {
		at := row.ConsumedAt.Time.UTC()
		rec.ConsumedAt = &at
	}
	if row.CreatedUserID.Valid {
		uid := fromPGUUID(row.CreatedUserID)
		rec.CreatedUserID = &uid
	}
	return rec, true, nil
}

// CheckUnspent returns (known, unspent, err).
func (r *RegisterTokens) CheckUnspent(ctx context.Context, rawToken string) (bool, bool, error) {
	if rawToken == "" {
		return false, false, nil
	}
	row, err := store.New(r.pool).GetRegisterTokenByHash(ctx, idpcrypto.HashSecret(rawToken))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, false, nil
		}
		return false, false, err
	}
	return true, !row.ConsumedAt.Valid, nil
}

// Registrations performs atomic token-gated account registration + session opening.
type Registrations struct {
	pool       *db.Pool
	sessionTTL time.Duration
}

func NewRegistrations(pool *db.Pool, sessionTTL time.Duration) *Registrations {
	return &Registrations{pool: pool, sessionTTL: sessionTTL}
}

// WithToken consumes rawToken, creates the user + factor + bootstrap roles + session in one transaction.
// Returns (result, tokenKnown, err).
func (r *Registrations) WithToken(
	ctx context.Context,
	rawToken, username string,
	passkey *NewPasskey,
) (RegistrationResult, bool, error) {
	validUser, err := ValidateUsername(username)
	if err != nil {
		return RegistrationResult{}, true, err
	}
	if rawToken == "" {
		return RegistrationResult{}, false, idpcrypto.AuthInvalidCredentials("invalid register token")
	}

	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return RegistrationResult{}, true, err
	}
	defer tx.Rollback(ctx)
	q := store.New(r.pool).WithTx(tx)

	tokRow, err := q.GetRegisterTokenByHashForUpdate(ctx, idpcrypto.HashSecret(rawToken))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return RegistrationResult{}, false, idpcrypto.AuthInvalidCredentials("invalid register token")
		}
		return RegistrationResult{}, true, err
	}
	if tokRow.ConsumedAt.Valid {
		return RegistrationResult{}, true, idpcrypto.AuthInvalidCredentials("register token already used")
	}

	// Check username free
	if _, err := q.GetUserByUsername(ctx, validUser); err == nil {
		return RegistrationResult{}, true, idpcrypto.AuthInvalidRequest("username already taken")
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return RegistrationResult{}, true, err
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	var (
		pwHash      *string
		generatedPW *string
	)
	if passkey == nil {
		pw, err := idpcrypto.RandomPassword()
		if err != nil {
			return RegistrationResult{}, true, err
		}
		h, err := idpcrypto.HashPassword(pw)
		if err != nil {
			return RegistrationResult{}, true, err
		}
		pwHash = &h
		generatedPW = &pw
	}

	userID := newUUID()
	_, err = q.InsertUser(ctx, store.InsertUserParams{
		ID:           toPGUUID(userID),
		Username:     validUser,
		PasswordHash: pwHash,
		CreatedAt:    pgtype.Timestamptz{Time: now, Valid: true},
	})
	if err != nil {
		if isUniqueViolation(err) {
			return RegistrationResult{}, true, idpcrypto.AuthInvalidRequest("username already taken")
		}
		return RegistrationResult{}, true, err
	}

	if passkey != nil {
		err = q.InsertWebAuthnCredential(ctx, store.InsertWebAuthnCredentialParams{
			CredentialID:       passkey.CredentialID,
			UserID:             toPGUUID(userID),
			Aaguid:             toPGUUID(passkey.AAGUID),
			PublicKey:          passkey.PublicKeySPKI,
			PublicKeyAlgorithm: passkey.PublicKeyAlgorithm,
			Counter:            passkey.Counter,
			CreatedAt:          pgtype.Timestamptz{Time: now, Valid: true},
		})
		if err != nil {
			if isUniqueViolation(err) {
				return RegistrationResult{}, true, idpcrypto.AuthInvalidRequest("passkey credential already registered")
			}
			return RegistrationResult{}, true, err
		}
	}

	roles := make([]string, len(BootstrapRoles))
	copy(roles, BootstrapRoles)
	sort.Strings(roles)
	for _, role := range roles {
		if err := q.InsertUserRole(ctx, store.InsertUserRoleParams{
			UserID:    toPGUUID(userID),
			Role:      role,
			CreatedAt: pgtype.Timestamptz{Time: now, Valid: true},
		}); err != nil {
			return RegistrationResult{}, true, err
		}
	}

	if err := q.ConsumeRegisterToken(ctx, store.ConsumeRegisterTokenParams{
		ID:            tokRow.ID,
		ConsumedAt:    pgtype.Timestamptz{Time: now, Valid: true},
		CreatedUserID: toPGUUID(userID),
	}); err != nil {
		return RegistrationResult{}, true, err
	}

	sessToken, err := idpcrypto.RandomCredential()
	if err != nil {
		return RegistrationResult{}, true, err
	}
	sessExp := now.Add(r.sessionTTL)
	if _, err := q.InsertSession(ctx, store.InsertSessionParams{
		ID:        toPGUUID(newUUID()),
		TokenHash: idpcrypto.HashSecret(sessToken),
		UserID:    toPGUUID(userID),
		CreatedAt: pgtype.Timestamptz{Time: now, Valid: true},
		ExpiresAt: pgtype.Timestamptz{Time: sessExp, Valid: true},
		DeviceID:  pgtype.UUID{},
	}); err != nil {
		return RegistrationResult{}, true, err
	}

	if err := tx.Commit(ctx); err != nil {
		return RegistrationResult{}, true, err
	}

	return RegistrationResult{
		Account: Account{
			UserID:    userID,
			Username:  validUser,
			Roles:     roles,
			CreatedAt: now,
		},
		SessionToken:      sessToken,
		SessionExpiresAt:  sessExp,
		GeneratedPassword: generatedPW,
	}, true, nil
}
