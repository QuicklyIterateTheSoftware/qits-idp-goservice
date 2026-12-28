package domain

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"qits.wohlben.eu/qits-idp-goservice/internal/apigen"
	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/downloadkeys"
	"qits.wohlben.eu/qits-idp-goservice/internal/store"
	"qits.wohlben.eu/qits-integrations-golib/downloadkey"
)

// ConnectingTokenPrefix starts a register token that connects a device (qits-5479). What follows is
// <download key>~<secret>. The stored hash is that of the whole string, as of every register token.
const ConnectingTokenPrefix = "qits_idp_"

// JoinRecord is what the list shows of the device a register token connects.
type JoinRecord struct {
	Purpose apigen.RegisterTokenPurpose
	// UserID is the user of a DEVICE token, or the id an INVITATION reserves.
	UserID     uuid.UUID
	Username   *string // nil when there is no such user
	DeviceName *string // nil until a device asked
	JoinedAt   *time.Time
}

// purposeOf reads a purpose that the table's check has let in.
func purposeOf(stored string) apigen.RegisterTokenPurpose {
	p, _ := apigen.ParseRegisterTokenPurpose(stored)
	return p
}

// ConnectingMint is a new token that connects a device. Key is its download key, which is no secret:
// it lets nobody join.
type ConnectingMint struct {
	RegisterTokenMint
	Key string
}

// MintConnecting mints an invitation that also connects one device of the person it is for.
func (r *RegisterTokens) MintConnecting(ctx context.Context, mintedBy string, ttl time.Duration) (ConnectingMint, error) {
	return r.mintConnecting(ctx, ttl, nil, func(q *store.Queries, m ConnectingMint, hash, keyID string) error {
		return q.InsertConnectingInvitation(ctx, store.InsertConnectingInvitationParams{
			ID: toPGUUID(m.ID), TokenHash: hash, MintedBy: mintedBy, KeyID: &keyID, MintedFor: toOptionalPGUUID(r.mintedFor),
			CreatedAt: pgtype.Timestamptz{Time: m.CreatedAt, Valid: true}, ExpiresAt: pgtype.Timestamptz{Time: m.ExpiresAt, Valid: true},
		})
	})
}

// MaxOpenDeviceTokens is how many DEVICE tokens one user may have open at a time, whoever made them.
const MaxOpenDeviceTokens = 5

// MintDevice mints a token that connects one device of an existing user, and registers nobody. It
// takes the place of the user's oldest unused one when they have too many: a page that showed a link
// and was closed must not keep the user from the next one.
func (r *RegisterTokens) MintDevice(ctx context.Context, mintedBy string, ttl time.Duration, user uuid.UUID) (ConnectingMint, error) {
	return r.mintConnecting(ctx, ttl, []uuid.UUID{user}, func(q *store.Queries, m ConnectingMint, hash, keyID string) error {
		if _, err := q.LockUser(ctx, toPGUUID(user)); errors.Is(err, pgx.ErrNoRows) {
			return idpcrypto.NotFound("no such user")
		} else if err != nil {
			return err
		}
		if err := q.ReplaceOldestDeviceToken(ctx, store.ReplaceOldestDeviceTokenParams{UserID: toPGUUID(user), RevokedBy: &mintedBy, MaxOpen: MaxOpenDeviceTokens}); err != nil {
			return err
		}
		n, err := q.InsertDeviceToken(ctx, store.InsertDeviceTokenParams{
			ID: toPGUUID(m.ID), TokenHash: hash, MintedBy: mintedBy, KeyID: &keyID, UserID: toPGUUID(user), MaxOpen: MaxOpenDeviceTokens,
			MintedFor: toOptionalPGUUID(r.mintedFor),
			CreatedAt: pgtype.Timestamptz{Time: m.CreatedAt, Valid: true}, ExpiresAt: pgtype.Timestamptz{Time: m.ExpiresAt, Valid: true},
		})
		if err != nil {
			return err
		}
		if n == 0 {
			return idpcrypto.Conflict(fmt.Sprintf("devices use all of this user's %d open device tokens: revoke one, or wait until one ends", MaxOpenDeviceTokens))
		}
		return nil
	})
}

func (r *RegisterTokens) mintConnecting(ctx context.Context, ttl time.Duration, users []uuid.UUID, insert func(q *store.Queries, m ConnectingMint, hash, keyID string) error) (ConnectingMint, error) {
	if ttl < MinRegisterTokenTTL || ttl > MaxRegisterTokenTTL {
		return ConnectingMint{}, idpcrypto.InvalidRequest("ttl must be between 1m and 168h (7 days)")
	}
	signer, err := r.keys.Key(ctx)
	if err != nil {
		return ConnectingMint{}, errors.Join(ErrNoDownloadKey, err)
	}
	secret, err := idpcrypto.RandomCredential()
	if err != nil {
		return ConnectingMint{}, err
	}
	// Whole seconds, as the end in the key.
	now := time.Now().UTC().Truncate(time.Second)
	id := downloadkey.NewID()
	m := ConnectingMint{RegisterTokenMint: RegisterTokenMint{ID: newUUID(), CreatedAt: now, ExpiresAt: now.Add(ttl).Truncate(time.Second)}}
	m.Key = signer.Issue(id, m.ExpiresAt)
	m.Token = ConnectingTokenPrefix + m.Key + "~" + secret
	err = r.insert(ctx, m.ID, users, func(q *store.Queries) error {
		return insert(q, m, idpcrypto.HashSecret(m.Token), downloadkey.IDText(id))
	})
	if err != nil {
		return ConnectingMint{}, err
	}
	return m, nil
}

// ErrNoDownloadKey: the signing key cannot be read or made. Everything else works without it.
var ErrNoDownloadKey = errors.New("the key that signs download keys is not there")

// SigningKey is the key that signs the tokens' download keys.
func (r *RegisterTokens) SigningKey(ctx context.Context) (*downloadkeys.Key, error) {
	return r.keys.Key(ctx)
}

// ListOwn reads the DEVICE tokens of one user, newest first, whoever made them.
func (r *RegisterTokens) ListOwn(ctx context.Context, user uuid.UUID) ([]Invitation, error) {
	all, err := r.List(ctx)
	if err != nil {
		return nil, err
	}
	own := []Invitation{}
	for _, i := range all {
		if i.Purpose == apigen.RegisterTokenPurposeDevice && i.UserID == user {
			own = append(own, i)
		}
	}
	return own, nil
}

// RevokeOwn is Revoke for a DEVICE token of user. Any other token is one that is not there.
func (r *RegisterTokens) RevokeOwn(ctx context.Context, id, user uuid.UUID, revokedBy string) error {
	own, err := r.ListOwn(ctx, user)
	if err != nil {
		return err
	}
	for _, i := range own {
		if i.ID == id {
			return r.Revoke(ctx, id, revokedBy)
		}
	}
	return idpcrypto.NotFound("no such device token")
}

// Binding is a token that belongs to the device that asks.
type Binding struct {
	ID      uuid.UUID
	User    uuid.UUID // the reserved one, for an INVITATION
	Purpose apigen.RegisterTokenPurpose
	// Asked and Joined are of CheckDevice: the device asked with the token before, and got its connection.
	Asked, Joined bool
	// Refusals is of CheckDevice too: how often CountRefusal counted.
	Refusals int
}

var (
	// ErrTokenRefused does not say why: the token is unknown, used, expired, revoked, or connects nothing.
	ErrTokenRefused = errors.New("the token was refused")
	// ErrAnotherDevice is for the holder of the right token alone.
	ErrAnotherDevice = errors.New("another device used the token")
)

// CheckDevice is BindDevice without the binding: its answer to this device now, which BindDevice alone makes certain.
func (r *RegisterTokens) CheckDevice(ctx context.Context, token, publicKey string) (Binding, error) {
	q, hash := store.New(r.pool), idpcrypto.HashSecret(token)
	row, err := q.CheckDevice(ctx, store.CheckDeviceParams{TokenHash: hash, DeviceKey: publicKey})
	if err != nil {
		return Binding{}, whyNotBound(ctx, q, hash, publicKey, err)
	}
	return Binding{ID: fromPGUUID(row.ID), User: fromPGUUID(row.UserID), Purpose: purposeOf(row.Purpose), Asked: row.Asked, Joined: row.Joined, Refusals: int(row.Refusals)}, nil
}

// BindDevice makes the token the property of the device with publicKey, the first that asks. The same
// device may ask again until the token ends.
func (r *RegisterTokens) BindDevice(ctx context.Context, token, publicKey, name string) (Binding, error) {
	q, hash := store.New(r.pool), idpcrypto.HashSecret(token)
	row, err := q.BindDevice(ctx, store.BindDeviceParams{TokenHash: hash, DeviceKey: publicKey, DeviceName: name})
	if err == nil {
		return Binding{ID: fromPGUUID(row.ID), User: fromPGUUID(row.UserID), Purpose: purposeOf(row.Purpose)}, nil
	}
	return Binding{}, whyNotBound(ctx, q, hash, publicKey, err)
}

// CountRefusal counts that a right token was refused for a name or a closed entrance, and answers how often it was.
func (r *RegisterTokens) CountRefusal(ctx context.Context, id uuid.UUID) (int, error) {
	n, err := store.New(r.pool).CountRefusal(ctx, toPGUUID(id))
	return int(n), err
}

// whyNotBound is the refusal of a token that err says is not there for the device.
func whyNotBound(ctx context.Context, q *store.Queries, hash, publicKey string, err error) error {
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	another, err := q.BoundToAnother(ctx, store.BoundToAnotherParams{TokenHash: hash, DeviceKey: publicKey})
	switch {
	case err != nil:
		return err
	case another:
		return ErrAnotherDevice
	}
	return ErrTokenRefused
}

// MarkJoined records that the device is connected. ErrTokenRefused when the token ended meanwhile: the
// clean-up then disconnects the device.
func (r *RegisterTokens) MarkJoined(ctx context.Context, id uuid.UUID, publicKey string) error {
	n, err := store.New(r.pool).MarkJoined(ctx, store.MarkJoinedParams{ID: toPGUUID(id), DeviceKey: publicKey})
	if err == nil && n == 0 {
		err = ErrTokenRefused
	}
	return err
}

// JoinedDevice is the device that joined with a token.
type JoinedDevice struct {
	Name     string
	JoinedAt time.Time
}

// JoinedDevice is the device that joined with an open invitation, or nil. Whoever registers is asked
// whether it is theirs: a stranger may have used the link first.
func (r *RegisterTokens) JoinedDevice(ctx context.Context, rawToken string) (*JoinedDevice, error) {
	if err := r.CheckOpen(ctx, rawToken); err != nil {
		return nil, err
	}
	row, err := store.New(r.pool).JoinedDevice(ctx, idpcrypto.HashSecret(rawToken))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &JoinedDevice{Name: row.DeviceName, JoinedAt: row.JoinedAt.Time}, nil
}

// DoorOpen reports whether the public path has to be open.
func (r *RegisterTokens) DoorOpen(ctx context.Context) (bool, error) {
	return store.New(r.pool).DoorOpen(ctx)
}

// EndedKey is a download key that ended before the end written into it.
type EndedKey struct {
	ID    string
	Until time.Time
}

func (r *RegisterTokens) EndedKeys(ctx context.Context) ([]EndedKey, error) {
	rows, err := store.New(r.pool).EndedKeys(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]EndedKey, 0, len(rows))
	for _, row := range rows {
		out = append(out, EndedKey{ID: row.KeyID, Until: row.KeyUntil.Time})
	}
	return out, nil
}

// LeftDevice is a device whose token ended without a user who let it in. BoundAt is when it first
// asked with a DEVICE token: what its user connected before that is not the token's. It is zero for an
// INVITATION, whose reserved id has no other devices.
type LeftDevice struct {
	Token     uuid.UUID
	Owner     uuid.UUID
	PublicKey string
	BoundAt   time.Time
	EndedAt   time.Time
}

// LeftDevices settles the ended tokens whose device stays, and takes some of the others for this task.
func (r *RegisterTokens) LeftDevices(ctx context.Context) ([]LeftDevice, error) {
	q := store.New(r.pool)
	if err := q.SettleEndedTokens(ctx); err != nil {
		return nil, err
	}
	rows, err := q.ClaimDevicesToDisconnect(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]LeftDevice, 0, len(rows))
	for _, row := range rows {
		if purposeOf(row.Purpose) == apigen.RegisterTokenPurposeInvitation {
			row.BoundAt.Time = time.Time{}
		}
		out = append(out, LeftDevice{Token: fromPGUUID(row.ID), Owner: fromPGUUID(row.UserID), PublicKey: row.DeviceKey, BoundAt: row.BoundAt.Time, EndedAt: row.EndedAt.Time})
	}
	return out, nil
}

// Swept records that the device of a token is disconnected.
func (r *RegisterTokens) Swept(ctx context.Context, token uuid.UUID) error {
	return store.New(r.pool).MarkSwept(ctx, toPGUUID(token))
}

// MintedOnServer is the maker of a token that somebody made on the server itself, with the idp's own
// command (qits-5482). It is neither a client's id nor user:<id>, and the list shows it as it is.
const MintedOnServer = "the server"

// MintedOnServerTTL is how long such a token is good. It is short: whoever makes one is about to use it,
// and nothing of it may stay behind.
const MintedOnServerTTL = time.Hour

// MadeOnServer are the tokens made on the server since then, oldest first.
func (r *RegisterTokens) MadeOnServer(ctx context.Context, since time.Time) ([]ServerToken, error) {
	rows, err := store.New(r.pool).MadeOnServer(ctx, store.MadeOnServerParams{MintedBy: MintedOnServer, CreatedAt: pgtype.Timestamptz{Time: since, Valid: true}})
	if err != nil {
		return nil, err
	}
	out := make([]ServerToken, 0, len(rows))
	for _, row := range rows {
		t := ServerToken{ID: fromPGUUID(row.ID), Purpose: purposeOf(row.Purpose), CreatedAt: row.CreatedAt.Time, ExpiresAt: row.ExpiresAt.Time}
		if row.Username != nil {
			t.Username = *row.Username
		}
		out = append(out, t)
	}
	return out, nil
}

// ServerToken is a token made on the server. Username is "" for an INVITATION nobody has used yet.
type ServerToken struct {
	ID        uuid.UUID
	Purpose   apigen.RegisterTokenPurpose
	Username  string
	CreatedAt time.Time
	ExpiresAt time.Time
}
