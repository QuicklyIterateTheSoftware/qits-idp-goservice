package domain

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-idp-goservice/internal/apigen"
	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/downloadkeys"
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

// How long a register token lasts (qits-5478).
const (
	RegisterTokenTTL    = 24 * time.Hour
	MinRegisterTokenTTL = time.Minute
	MaxRegisterTokenTTL = 7 * 24 * time.Hour
)

// errRegisterToken is the one refusal of a register token. Whether it is unknown, spent, expired or
// revoked is for the list alone: whoever tries tokens learns nothing from it.
var errRegisterToken = idpcrypto.AuthInvalidCredentials("invalid register token: it is unknown, used, expired or revoked")

// RegisterTokenMint is returned when an admin mints an invite token.
type RegisterTokenMint struct {
	ID        uuid.UUID
	Token     string
	CreatedAt time.Time
	ExpiresAt time.Time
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

// Invitation is a register token as the list shows it: never the token or its hash.
type Invitation struct {
	RegisterTokenRecord
	State     apigen.RegisterTokenState
	ExpiresAt time.Time
	// MintedBy and RevokedBy are a client's id, user:<uuid> or agent:<id>; RevokedBy also device:<uuid>, the
	// removed phone that the token was made on. The names are the same, but
	// for a user who is not deleted the username.
	MintedBy        string
	MintedByName    string
	CreatedUsername *string // kept when the user is deleted
	RevokedAt       *time.Time
	RevokedBy       *string
	RevokedByName   *string
	JoinRecord
}

// registerTokenState is derived, never stored.
func registerTokenState(consumedAt, revokedAt, expiresAt pgtype.Timestamptz, now time.Time) apigen.RegisterTokenState {
	switch {
	case consumedAt.Valid:
		return apigen.RegisterTokenStateUsed
	case revokedAt.Valid:
		return apigen.RegisterTokenStateRevoked
	case !now.Before(expiresAt.Time):
		return apigen.RegisterTokenStateExpired
	}
	return apigen.RegisterTokenStateOpen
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

// Delete removes a user and all child records in strict FK order, then emits UserDeleted. It revokes the
// open register tokens that the user or an agent of theirs made, or they could register again with one; by
// is who deletes, for the record. The database ends the tokens of their agents with them. The last admin
// stays: only an admin can invite the next one.
//
// Every transaction that locks more than one of these rows takes them in this order, or it deadlocks with a
// deletion (qits-5621): the admin role rows (LockAdmins), the user (LockUser), then what belongs to the user:
// register tokens, devices, sessions, codes, refresh tokens, passkeys. One that holds a row of the user may
// still insert another: its foreign key passes LockUser.
func (u *Users) Delete(ctx context.Context, username string, selfUserID *uuid.UUID, by string) error {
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
	admins, err := q.LockAdmins(ctx)
	if err != nil {
		return err
	}
	if len(admins) == 1 && admins[0] == pgUID {
		return idpcrypto.Conflict("the last admin cannot be deleted")
	}
	if _, err := q.LockUser(ctx, pgUID); errors.Is(err, pgx.ErrNoRows) {
		return idpcrypto.NotFound("no such user")
	} else if err != nil {
		return err
	}

	if err := q.RevokeRegisterTokensOfMaker(ctx, store.RevokeRegisterTokensOfMakerParams{
		UserID:    pgUID,
		RevokedBy: &by,
		Now:       pgtype.Timestamptz{Time: time.Now().UTC().Truncate(time.Microsecond), Valid: true},
	}); err != nil {
		return err
	}
	// A mint that came first has committed, so its token is seen here.
	if err := q.RevokeDeviceTokensOfUser(ctx, store.RevokeDeviceTokensOfUserParams{
		UserID:    pgUID,
		RevokedBy: &by,
		Now:       pgtype.Timestamptz{Time: time.Now().UTC().Truncate(time.Microsecond), Valid: true},
	}); err != nil {
		return err
	}
	if err := q.DetachRegisterTokensForUser(ctx, pgUID); err != nil {
		return err
	}
	if err := q.DeleteDevicesByUser(ctx, pgUID); err != nil {
		return err
	}
	if err := q.DeleteSessionsByUser(ctx, pgUID); err != nil {
		return err
	}
	if err := q.DeleteAuthorizationCodesByUser(ctx, pgUID); err != nil {
		return err
	}
	if err := untilNone(func() (int64, error) { return q.DeleteRefreshTokensByUser(ctx, pgUID) }); err != nil {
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

// AddPasskey adds a passkey to an account. When that was deleted meanwhile, it answers as without a session.
func (u *Users) AddPasskey(ctx context.Context, userID uuid.UUID, pk NewPasskey) error {
	now := time.Now().UTC().Truncate(time.Microsecond)
	err := withUser(ctx, u.pool, userID, idpcrypto.AuthInvalidCredentials("session required"), func(q *store.Queries) error {
		return q.InsertWebAuthnCredential(ctx, store.InsertWebAuthnCredentialParams{
			CredentialID:       pk.CredentialID,
			UserID:             toPGUUID(userID),
			Aaguid:             toPGUUID(pk.AAGUID),
			PublicKey:          pk.PublicKeySPKI,
			PublicKeyAlgorithm: pk.PublicKeyAlgorithm,
			Counter:            pk.Counter,
			CreatedAt:          pgtype.Timestamptz{Time: now, Valid: true},
		})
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
	keys *downloadkeys.Store // signs the keys of the tokens that connect a device
	// mintedFor is the person whose agent mints (For).
	mintedFor *uuid.UUID
	// madeOn is the phone whose sign-in mints (On).
	madeOn *phone
}

// phone is a device of the qits app and who is signed in on it.
type phone struct{ id, user uuid.UUID }

func NewRegisterTokens(pool *db.Pool) *RegisterTokens {
	return &RegisterTokens{pool: pool, keys: downloadkeys.NewStore(pool)}
}

// For mints for an agent of person: what it makes counts only while they are an admin, and ends when they
// are deleted. nil: whoever mints is no agent, or one that names nobody.
func (r *RegisterTokens) For(person *uuid.UUID) *RegisterTokens {
	c := *r
	c.mintedFor = person
	return &c
}

// On mints for user, who asks from the phone with id (idpcrypto.PeerIDClaim): only while they are signed in on
// it, and what it makes ends when the phone is removed. nil: whoever mints uses no phone.
func (r *RegisterTokens) On(id *uuid.UUID, user uuid.UUID) *RegisterTokens {
	c := *r
	c.madeOn = nil
	if id != nil {
		c.madeOn = &phone{*id, user}
	}
	return &c
}

// insert runs write in a transaction, and notes the phone at the token with id that write inserts. users are those
// whom write locks. With who is on the phone they are locked first, before the sign-in on it: Delete has the order.
// Two of them go by their id, or two admins who mint for each other deadlock.
func (r *RegisterTokens) insert(ctx context.Context, id uuid.UUID, users []uuid.UUID, write func(q *store.Queries) error) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	q := store.New(tx)
	if r.madeOn != nil {
		first := append([]uuid.UUID{r.madeOn.user}, users...)
		slices.SortFunc(first, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
		for _, user := range first {
			// One who is gone is refused below: here as signed out, in write as no such user.
			if _, err := q.LockUser(ctx, toPGUUID(user)); err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		_, err := q.LockSignInOnPhone(ctx, store.LockSignInOnPhoneParams{PeerID: toPGUUID(r.madeOn.id), UserID: toPGUUID(r.madeOn.user)})
		if errors.Is(err, pgx.ErrNoRows) {
			return idpcrypto.AccessDenied("this phone was removed or signed out")
		}
		if err != nil {
			return err
		}
	}
	if err := write(q); err != nil {
		return err
	}
	if r.madeOn != nil {
		if err := q.SetTokenMadeOn(ctx, store.SetTokenMadeOnParams{ID: toPGUUID(id), MadeOn: toPGUUID(r.madeOn.id)}); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// Mint mints a token that ends after ttl.
func (r *RegisterTokens) Mint(ctx context.Context, mintedBy string, ttl time.Duration) (RegisterTokenMint, error) {
	if ttl < MinRegisterTokenTTL || ttl > MaxRegisterTokenTTL {
		return RegisterTokenMint{}, idpcrypto.InvalidRequest("ttl must be between 1m and 168h (7 days)")
	}
	raw, err := idpcrypto.RandomCredential()
	if err != nil {
		return RegisterTokenMint{}, err
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	id := newUUID()
	var row store.InsertRegisterTokenRow
	err = r.insert(ctx, id, nil, func(q *store.Queries) (err error) {
		row, err = q.InsertRegisterToken(ctx, store.InsertRegisterTokenParams{
			ID:        toPGUUID(id),
			TokenHash: idpcrypto.HashSecret(raw),
			MintedBy:  mintedBy,
			CreatedAt: pgtype.Timestamptz{Time: now, Valid: true},
			ExpiresAt: pgtype.Timestamptz{Time: now.Add(ttl), Valid: true},
			MintedFor: toOptionalPGUUID(r.mintedFor),
		})
		return err
	})
	if err != nil {
		return RegisterTokenMint{}, err
	}
	return RegisterTokenMint{
		ID:        fromPGUUID(row.ID),
		Token:     raw,
		CreatedAt: row.CreatedAt.Time.UTC(),
		ExpiresAt: row.ExpiresAt.Time.UTC(),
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
	return registerTokenRecord(row.ID, row.CreatedAt, row.ConsumedAt, row.CreatedUserID), true, nil
}

func registerTokenRecord(id pgtype.UUID, createdAt, consumedAt pgtype.Timestamptz, createdUserID pgtype.UUID) RegisterTokenRecord {
	rec := RegisterTokenRecord{ID: fromPGUUID(id), CreatedAt: createdAt.Time.UTC(), ConsumedAt: optionalInstant(consumedAt)}
	if createdUserID.Valid {
		uid := fromPGUUID(createdUserID)
		rec.CreatedUserID = &uid
	}
	return rec
}

func optionalInstant(t pgtype.Timestamptz) *time.Time {
	if !t.Valid {
		return nil
	}
	at := t.Time.UTC()
	return &at
}

// List reads every register token, newest first.
func (r *RegisterTokens) List(ctx context.Context) ([]Invitation, error) {
	rows, err := store.New(r.pool).ListRegisterTokens(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	out := make([]Invitation, 0, len(rows))
	for _, row := range rows {
		inv := Invitation{
			RegisterTokenRecord: registerTokenRecord(row.ID, row.CreatedAt, row.ConsumedAt, row.CreatedUserID),
			State:               registerTokenState(row.ConsumedAt, row.RevokedAt, row.ExpiresAt, now),
			ExpiresAt:           row.ExpiresAt.Time.UTC(),
			MintedBy:            row.MintedBy,
			MintedByName:        row.MintedBy,
			CreatedUsername:     row.CreatedUsername,
			RevokedAt:           optionalInstant(row.RevokedAt),
			RevokedBy:           row.RevokedBy,
			RevokedByName:       row.RevokedBy,
			JoinRecord: JoinRecord{
				Purpose: purposeOf(row.Purpose), UserID: fromPGUUID(row.UserID), Username: row.UserUsername,
				DeviceName: row.DeviceName, JoinedAt: optionalInstant(row.JoinedAt),
			},
		}
		if row.MintedByUsername != nil {
			inv.MintedByName = *row.MintedByUsername
		}
		if row.RevokedByUsername != nil {
			inv.RevokedByName = row.RevokedByUsername
		}
		if inv.CreatedUsername == nil { // spent by the release before qits-5478
			inv.CreatedUsername = row.MadeUsername
		}
		out = append(out, inv)
	}
	return out, nil
}

// Revoke ends an open register token at once. One that is not open any more is a conflict. The state is
// checked and changed in one statement, which waits for a registration that holds the row.
func (r *RegisterTokens) Revoke(ctx context.Context, id uuid.UUID, revokedBy string) error {
	q := store.New(r.pool)
	now := time.Now().UTC().Truncate(time.Microsecond)
	n, err := q.RevokeRegisterToken(ctx, store.RevokeRegisterTokenParams{
		ID:        toPGUUID(id),
		Now:       pgtype.Timestamptz{Time: now, Valid: true},
		RevokedBy: &revokedBy,
	})
	if err != nil || n > 0 {
		return err
	}
	row, err := q.GetRegisterTokenByID(ctx, toPGUUID(id))
	if errors.Is(err, pgx.ErrNoRows) {
		return idpcrypto.NotFound("no such register token")
	}
	if err != nil {
		return err
	}
	return idpcrypto.Conflict("the register token is not open any more: it is " +
		registerTokenState(row.ConsumedAt, row.RevokedAt, row.ExpiresAt, now).String())
}

// CheckOpen refuses a token that nobody can register with. It is only a courtesy before the passkey
// ceremony: Registrations.WithToken decides.
func (r *RegisterTokens) CheckOpen(ctx context.Context, rawToken string) error {
	open, err := store.New(r.pool).OpenRegisterTokenExists(ctx, store.OpenRegisterTokenExistsParams{
		TokenHash: idpcrypto.HashSecret(rawToken),
		Now:       pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true},
	})
	if err == nil && !open {
		err = errRegisterToken
	}
	return err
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
// keepDevice: the person said that the device which joined with the token is theirs. Otherwise the
// clean-up disconnects it.
// Returns (result, tokenKnown, err).
func (r *Registrations) WithToken(
	ctx context.Context,
	rawToken, username string,
	passkey *NewPasskey,
	keepDevice bool,
) (RegistrationResult, bool, error) {
	validUser, err := ValidateUsername(username)
	if err != nil {
		return RegistrationResult{}, true, err
	}
	if rawToken == "" {
		return RegistrationResult{}, false, errRegisterToken
	}

	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return RegistrationResult{}, true, err
	}
	defer tx.Rollback(ctx)
	q := store.New(r.pool).WithTx(tx)

	tokRow, err := q.LockRegisterToken(ctx, idpcrypto.HashSecret(rawToken))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return RegistrationResult{}, false, errRegisterToken
		}
		return RegistrationResult{}, true, err
	}
	// Read after the wait for the row: the token may have ended meanwhile.
	now := time.Now().UTC().Truncate(time.Microsecond)
	if registerTokenState(tokRow.ConsumedAt, tokRow.RevokedAt, tokRow.ExpiresAt, now) != apigen.RegisterTokenStateOpen {
		return RegistrationResult{}, true, errRegisterToken
	}

	// Check username free
	if _, err := q.GetUserByUsername(ctx, validUser); err == nil {
		return RegistrationResult{}, true, idpcrypto.AuthInvalidRequest("username already taken")
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return RegistrationResult{}, true, err
	}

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

	userID := fromPGUUID(tokRow.UserID) // reserved when the token was minted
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

	spent, err := q.ConsumeRegisterToken(ctx, store.ConsumeRegisterTokenParams{
		ID:              tokRow.ID,
		Now:             pgtype.Timestamptz{Time: now, Valid: true},
		CreatedUserID:   toPGUUID(userID),
		CreatedUsername: &validUser,
		KeepDevice:      keepDevice,
	})
	if err != nil {
		return RegistrationResult{}, true, err
	}
	if spent == 0 {
		return RegistrationResult{}, true, errRegisterToken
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
