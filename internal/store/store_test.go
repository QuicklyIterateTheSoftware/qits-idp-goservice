package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"qits.wohlben.eu/qits-idp-goservice/internal/store"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

func TestMain(m *testing.M) { testkit.Main(m) }

var base = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func ts(offsetSec int) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: base.Add(time.Duration(offsetSec) * time.Second), Valid: true}
}

func uid(n byte) pgtype.UUID {
	return pgtype.UUID{Bytes: [16]byte{15: n, 0: 0xA0}, Valid: true}
}

func sp(s string) *string { return &s }

func sameTime(t *testing.T, what string, got, want pgtype.Timestamptz) {
	t.Helper()
	if got.Valid != want.Valid || (want.Valid && !got.Time.Equal(want.Time)) {
		t.Fatalf("%s: got %v want %v", what, got, want)
	}
}

func eq[T comparable](t *testing.T, what string, got, want T) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: got %v want %v", what, got, want)
	}
}

func noErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newQ(t *testing.T) (*store.Queries, context.Context) {
	t.Helper()
	return store.New(testkit.Database(t)), context.Background()
}

func TestSigningKeys(t *testing.T) {
	q, ctx := newQ(t)
	keys, err := q.ListSigningKeys(ctx)
	noErr(t, err)
	eq(t, "empty", len(keys), 0)

	for i, kid := range []string{"k1", "k2"} {
		noErr(t, q.InsertSigningKey(ctx, store.InsertSigningKeyParams{
			Kid: kid, Algorithm: "RS256", Status: "ACTIVE",
			PrivateKeyPem: "priv-" + kid, PublicKeyPem: "pub-" + kid, CreatedAt: ts(i),
		}))
	}
	noErr(t, q.RetireSigningKey(ctx, store.RetireSigningKeyParams{Kid: "k1", RetiredAt: ts(100)}))

	keys, err = q.ListSigningKeys(ctx)
	noErr(t, err)
	eq(t, "count", len(keys), 2)
	// newest first
	eq(t, "first", keys[0].Kid, "k2")
	eq(t, "k2 status", keys[0].Status, "ACTIVE")
	eq(t, "k2 retired", keys[0].RetiredAt.Valid, false)
	eq(t, "k1 status", keys[1].Status, "RETIRED")
	eq(t, "k1 alg", keys[1].Algorithm, "RS256")
	eq(t, "k1 priv", keys[1].PrivateKeyPem, "priv-k1")
	eq(t, "k1 pub", keys[1].PublicKeyPem, "pub-k1")
	sameTime(t, "k1 retired", keys[1].RetiredAt, ts(100))
	sameTime(t, "k1 created", keys[1].CreatedAt, ts(0))

	noErr(t, q.DeleteAllSigningKeys(ctx))
	keys, err = q.ListSigningKeys(ctx)
	noErr(t, err)
	eq(t, "after delete", len(keys), 0)
}

func TestServiceClients(t *testing.T) {
	q, ctx := newQ(t)
	_, err := q.GetServiceClient(ctx, "nope")
	if err == nil {
		t.Fatal("expected no rows")
	}

	row, err := q.InsertServiceClient(ctx, store.InsertServiceClientParams{
		ClientID: "svc-a", SecretHash: "h1", CreatedBy: "alice", CreatedAt: ts(0),
	})
	noErr(t, err)
	eq(t, "client", row.ClientID, "svc-a")
	eq(t, "hash", row.SecretHash, "h1")
	eq(t, "by", row.CreatedBy, "alice")
	eq(t, "prev nil", row.PreviousSecretHash == nil, true)
	eq(t, "rotated null", row.RotatedAt.Valid, false)

	_, err = q.InsertServiceClient(ctx, store.InsertServiceClientParams{ClientID: "svc-a", SecretHash: "x", CreatedBy: "b", CreatedAt: ts(1)})
	if err == nil {
		t.Fatal("duplicate insert must fail")
	}

	// DoNothing keeps the original row, and inserts a new one.
	noErr(t, q.InsertServiceClientDoNothing(ctx, store.InsertServiceClientDoNothingParams{ClientID: "svc-a", SecretHash: "other", CreatedBy: "mallory", CreatedAt: ts(5)}))
	noErr(t, q.InsertServiceClientDoNothing(ctx, store.InsertServiceClientDoNothingParams{ClientID: "svc-b", SecretHash: "hb", CreatedBy: "bob", CreatedAt: ts(2)}))
	got, err := q.GetServiceClient(ctx, "svc-a")
	noErr(t, err)
	eq(t, "unchanged hash", got.SecretHash, "h1")
	eq(t, "unchanged by", got.CreatedBy, "alice")

	rot, err := q.RotateServiceClientSecret(ctx, store.RotateServiceClientSecretParams{
		ClientID: "svc-a", PreviousValidUntil: ts(50), SecretHash: "h2", RotatedAt: ts(10),
	})
	noErr(t, err)
	eq(t, "new hash", rot.SecretHash, "h2")
	eq(t, "prev hash", *rot.PreviousSecretHash, "h1")
	sameTime(t, "prev until", rot.PreviousValidUntil, ts(50))
	sameTime(t, "rotated", rot.RotatedAt, ts(10))

	_, err = q.RotateServiceClientSecret(ctx, store.RotateServiceClientSecretParams{ClientID: "missing"})
	if err == nil {
		t.Fatal("rotate of missing client must fail")
	}

	list, err := q.ListServiceClients(ctx)
	noErr(t, err)
	eq(t, "count", len(list), 2)
	eq(t, "order0", list[0].ClientID, "svc-a")
	eq(t, "order1", list[1].ClientID, "svc-b")

	n, err := q.DeleteServiceClient(ctx, "svc-a")
	noErr(t, err)
	eq(t, "deleted", n, int64(1))
	n, err = q.DeleteServiceClient(ctx, "svc-a")
	noErr(t, err)
	eq(t, "deleted again", n, int64(0))
}

func TestMarkers(t *testing.T) {
	q, ctx := newQ(t)
	has, err := q.HasSeedMarker(ctx)
	noErr(t, err)
	eq(t, "seed empty", has, false)
	has, err = q.HasAdoptionMarker(ctx)
	noErr(t, err)
	eq(t, "adopt empty", has, false)

	noErr(t, q.InsertSeedMarker(ctx, store.InsertSeedMarkerParams{ClientID: "c", SeededAt: ts(0)}))
	noErr(t, q.InsertSeedMarker(ctx, store.InsertSeedMarkerParams{ClientID: "again", SeededAt: ts(1)}))
	noErr(t, q.InsertAdoptionMarker(ctx, ts(0)))
	noErr(t, q.InsertAdoptionMarker(ctx, ts(1)))

	has, err = q.HasSeedMarker(ctx)
	noErr(t, err)
	eq(t, "seed set", has, true)
	has, err = q.HasAdoptionMarker(ctx)
	noErr(t, err)
	eq(t, "adopt set", has, true)
}

func TestCommissionedClients(t *testing.T) {
	q, ctx := newQ(t)
	_, err := q.GetCommissionedClient(ctx, "x")
	if err == nil {
		t.Fatal("expected no rows")
	}
	ins := func(id, owner string, off int, refs *string) store.IdpClient {
		r, err := q.InsertCommissionedClient(ctx, store.InsertCommissionedClientParams{
			ClientID: id, SecretHash: "h-" + id, Owner: owner, ContextKind: "PROJECT", ContextID: "ctx-" + id,
			Claims: sp(`{"a":1}`), GitRefs: refs, CreatedAt: ts(off),
		})
		noErr(t, err)
		return r
	}
	r := ins("c1", "own", 1, nil)
	eq(t, "id", r.ClientID, "c1")
	eq(t, "kind", r.ContextKind, "PROJECT")
	eq(t, "ctx", r.ContextID, "ctx-c1")
	eq(t, "claims", *r.Claims, `{"a":1}`)
	eq(t, "refs nil", r.GitRefs == nil, true)
	ins("c0", "own", 0, sp("refs0"))
	ins("c2", "other", 2, nil)

	got, err := q.GetCommissionedClient(ctx, "c0")
	noErr(t, err)
	eq(t, "get refs", *got.GitRefs, "refs0")
	eq(t, "get hash", got.SecretHash, "h-c0")
	eq(t, "get owner", got.Owner, "own")

	list, err := q.ListCommissionedClientsByOwner(ctx, "own")
	noErr(t, err)
	eq(t, "count", len(list), 2)
	eq(t, "order0", list[0].ClientID, "c0")
	eq(t, "order1", list[1].ClientID, "c1")

	upd, err := q.UpdateCommissionedClientGitRefs(ctx, store.UpdateCommissionedClientGitRefsParams{ClientID: "c1", Owner: "own", GitRefs: sp("new")})
	noErr(t, err)
	eq(t, "updated", *upd.GitRefs, "new")
	_, err = q.UpdateCommissionedClientGitRefs(ctx, store.UpdateCommissionedClientGitRefsParams{ClientID: "c1", Owner: "wrong", GitRefs: sp("zzz")})
	if err == nil {
		t.Fatal("wrong owner must not match")
	}
	got, err = q.GetCommissionedClient(ctx, "c1")
	noErr(t, err)
	eq(t, "kept", *got.GitRefs, "new")

	n, err := q.DeleteCommissionedClient(ctx, "c1")
	noErr(t, err)
	eq(t, "deleted", n, int64(1))
	n, err = q.DeleteCommissionedClient(ctx, "c1")
	noErr(t, err)
	eq(t, "deleted again", n, int64(0))
}

func TestCommissionedTokens(t *testing.T) {
	q, ctx := newQ(t)
	ins := func(n byte, subject, owner string, off int) store.IdpToken {
		r, err := q.InsertCommissionedToken(ctx, store.InsertCommissionedTokenParams{
			ID: uid(n), Subject: subject, TokenHash: "th-" + subject, Owner: owner, ContextKind: "WORKSPACE",
			ContextID: "ctx-" + subject, Claims: sp("{}"), CreatedAt: ts(off), ExpiresAt: ts(off + 1000),
		})
		noErr(t, err)
		return r
	}
	r := ins(1, "s1", "own", 1)
	eq(t, "id", r.ID, uid(1))
	eq(t, "subject", r.Subject, "s1")
	eq(t, "ctx", r.ContextID, "ctx-s1")
	eq(t, "refs nil", r.GitRefs == nil, true)
	sameTime(t, "exp", r.ExpiresAt, ts(1001))
	ins(2, "s0", "own", 0)
	ins(3, "s2", "other", 2)

	_, err := q.GetCommissionedTokenByHash(ctx, "none")
	if err == nil {
		t.Fatal("expected no rows")
	}
	byHash, err := q.GetCommissionedTokenByHash(ctx, "th-s1")
	noErr(t, err)
	eq(t, "byHash", byHash.ID, uid(1))
	byID, err := q.GetCommissionedTokenByID(ctx, uid(2))
	noErr(t, err)
	eq(t, "byID", byID.Subject, "s0")
	bySub, err := q.GetCommissionedTokenBySubjectForUpdate(ctx, "s2")
	noErr(t, err)
	eq(t, "bySubject", bySub.ID, uid(3))

	list, err := q.ListCommissionedTokensByOwner(ctx, "own")
	noErr(t, err)
	eq(t, "count", len(list), 2)
	eq(t, "order0", list[0].Subject, "s0")
	eq(t, "order1", list[1].Subject, "s1")

	rot, err := q.RotateCommissionedToken(ctx, store.RotateCommissionedTokenParams{
		ID: uid(1), Owner: "newowner", TokenHash: "rotated", Claims: sp(`{"r":1}`), GitRefs: sp("g"),
		CreatedAt: ts(500), ExpiresAt: ts(900),
	})
	noErr(t, err)
	eq(t, "owner", rot.Owner, "newowner")
	eq(t, "hash", rot.TokenHash, "rotated")
	eq(t, "claims", *rot.Claims, `{"r":1}`)
	eq(t, "refs", *rot.GitRefs, "g")
	eq(t, "subject kept", rot.Subject, "s1")
	sameTime(t, "created", rot.CreatedAt, ts(500))
	sameTime(t, "expires", rot.ExpiresAt, ts(900))

	upd, err := q.UpdateCommissionedTokenGitRefs(ctx, store.UpdateCommissionedTokenGitRefsParams{ID: uid(3), Owner: "other", GitRefs: sp("x")})
	noErr(t, err)
	eq(t, "refs updated", *upd.GitRefs, "x")
	_, err = q.UpdateCommissionedTokenGitRefs(ctx, store.UpdateCommissionedTokenGitRefsParams{ID: uid(3), Owner: "bad", GitRefs: sp("y")})
	if err == nil {
		t.Fatal("wrong owner must not match")
	}

	n, err := q.DeleteCommissionedToken(ctx, uid(3))
	noErr(t, err)
	eq(t, "deleted", n, int64(1))
	n, err = q.DeleteCommissionedToken(ctx, uid(3))
	noErr(t, err)
	eq(t, "deleted again", n, int64(0))
}

func TestUsersRolesRegisterTokensWebAuthn(t *testing.T) {
	q, ctx := newQ(t)

	u1, err := q.InsertUser(ctx, store.InsertUserParams{ID: uid(1), Username: "alice", PasswordHash: sp("pw"), CreatedAt: ts(0)})
	noErr(t, err)
	eq(t, "username", u1.Username, "alice")
	eq(t, "pw", *u1.PasswordHash, "pw")
	_, err = q.InsertUser(ctx, store.InsertUserParams{ID: uid(2), Username: "bob", CreatedAt: ts(1)})
	noErr(t, err)
	_, err = q.InsertUser(ctx, store.InsertUserParams{ID: uid(3), Username: "alice", CreatedAt: ts(1)})
	if err == nil {
		t.Fatal("duplicate username must fail")
	}

	byID, err := q.GetUserByID(ctx, uid(1))
	noErr(t, err)
	eq(t, "byID", byID.Username, "alice")
	lock, err := q.GetUserByIDForUpdate(ctx, uid(2))
	noErr(t, err)
	eq(t, "forUpdate", lock.Username, "bob")
	eq(t, "no pw", lock.PasswordHash == nil, true)
	byName, err := q.GetUserByUsername(ctx, "bob")
	noErr(t, err)
	eq(t, "byName", byName.ID, uid(2))
	if _, err := q.GetUserByUsername(ctx, "zed"); err == nil {
		t.Fatal("expected no rows")
	}
	users, err := q.ListUsers(ctx)
	noErr(t, err)
	eq(t, "users", len(users), 2)

	n, err := q.UpdateUserPassword(ctx, store.UpdateUserPasswordParams{ID: uid(2), PasswordHash: sp("new")})
	noErr(t, err)
	eq(t, "pw rows", n, int64(1))
	byID, err = q.GetUserByID(ctx, uid(2))
	noErr(t, err)
	eq(t, "pw set", *byID.PasswordHash, "new")
	n, err = q.UpdateUserPassword(ctx, store.UpdateUserPasswordParams{ID: uid(9), PasswordHash: sp("x")})
	noErr(t, err)
	eq(t, "pw none", n, int64(0))

	// roles
	noErr(t, q.InsertUserRole(ctx, store.InsertUserRoleParams{UserID: uid(1), Role: "admin", CreatedAt: ts(0)}))
	noErr(t, q.InsertUserRole(ctx, store.InsertUserRoleParams{UserID: uid(1), Role: "admin", CreatedAt: ts(1)}))
	noErr(t, q.InsertUserRole(ctx, store.InsertUserRoleParams{UserID: uid(1), Role: "dev", CreatedAt: ts(1)}))
	noErr(t, q.InsertUserRole(ctx, store.InsertUserRoleParams{UserID: uid(2), Role: "dev", CreatedAt: ts(1)}))
	roles, err := q.ListUserRoles(ctx, uid(1))
	noErr(t, err)
	eq(t, "roles", len(roles), 2)
	all, err := q.ListAllUserRoles(ctx)
	noErr(t, err)
	eq(t, "all roles", len(all), 3)
	noErr(t, q.DeleteUserRoles(ctx, uid(1)))
	roles, err = q.ListUserRoles(ctx, uid(1))
	noErr(t, err)
	eq(t, "roles gone", len(roles), 0)

	// register tokens
	rt, err := q.InsertRegisterToken(ctx, store.InsertRegisterTokenParams{ID: uid(10), TokenHash: "rh", MintedBy: "alice", CreatedAt: ts(0), ExpiresAt: ts(30)})
	noErr(t, err)
	sameTime(t, "rt expires", rt.ExpiresAt, ts(30))
	byRid, err := q.GetRegisterTokenByID(ctx, uid(10))
	noErr(t, err)
	eq(t, "rt consumed", byRid.ConsumedAt.Valid, false)
	eq(t, "rt user", byRid.CreatedUserID.Valid, false)
	locked, err := q.LockRegisterToken(ctx, "rh")
	noErr(t, err)
	eq(t, "rt locked", locked.ID, uid(10))
	for _, c := range []struct {
		hash string
		at   int
		want bool
	}{{"rh", 29, true}, {"rh", 30, false}, {"nope", 1, false}} {
		open, err := q.OpenRegisterTokenExists(ctx, store.OpenRegisterTokenExistsParams{TokenHash: c.hash, Now: ts(c.at)})
		noErr(t, err)
		eq(t, "rt open", open, c.want)
	}
	name := "bob"
	spend := func(at int) int64 {
		n, err := q.ConsumeRegisterToken(ctx, store.ConsumeRegisterTokenParams{ID: uid(10), Now: ts(at), CreatedUserID: uid(2), CreatedUsername: &name})
		noErr(t, err)
		return n
	}
	eq(t, "spent at its end", spend(30), int64(0))
	eq(t, "spent", spend(20), int64(1))
	eq(t, "spent again", spend(21), int64(0))
	revoked, err := q.RevokeRegisterToken(ctx, store.RevokeRegisterTokenParams{ID: uid(10), Now: ts(22), RevokedBy: &name})
	noErr(t, err)
	eq(t, "revoked after it was spent", revoked, int64(0))
	byRid, err = q.GetRegisterTokenByID(ctx, uid(10))
	noErr(t, err)
	sameTime(t, "consumed", byRid.ConsumedAt, ts(20))
	eq(t, "created user", byRid.CreatedUserID, uid(2))
	noErr(t, q.DetachRegisterTokensForUser(ctx, uid(2)))
	byRid, err = q.GetRegisterTokenByID(ctx, uid(10))
	noErr(t, err)
	eq(t, "detached", byRid.CreatedUserID.Valid, false)
	sameTime(t, "still consumed", byRid.ConsumedAt, ts(20))

	// webauthn
	cred := func(id string, user pgtype.UUID, off int) store.InsertWebAuthnCredentialParams {
		return store.InsertWebAuthnCredentialParams{
			CredentialID: id, UserID: user, Aaguid: uid(77), PublicKey: []byte{1, 2, 3},
			PublicKeyAlgorithm: -7, Counter: 1, CreatedAt: ts(off),
		}
	}
	noErr(t, q.InsertWebAuthnCredential(ctx, cred("cb", uid(1), 1)))
	noErr(t, q.InsertWebAuthnCredential(ctx, cred("ca", uid(1), 0)))
	noErr(t, q.InsertWebAuthnCredential(ctx, cred("cc", uid(2), 2)))
	c, err := q.GetWebAuthnCredential(ctx, "ca")
	noErr(t, err)
	eq(t, "cred user", c.UserID, uid(1))
	eq(t, "cred aaguid", c.Aaguid, uid(77))
	eq(t, "cred alg", c.PublicKeyAlgorithm, int64(-7))
	eq(t, "cred key", string(c.PublicKey), "\x01\x02\x03")
	if _, err := q.GetWebAuthnCredential(ctx, "none"); err == nil {
		t.Fatal("expected no rows")
	}
	creds, err := q.ListWebAuthnCredentialsByUser(ctx, uid(1))
	noErr(t, err)
	eq(t, "cred count", len(creds), 2)
	eq(t, "cred order0", creds[0].CredentialID, "ca")
	eq(t, "cred order1", creds[1].CredentialID, "cb")
	cnt, err := q.CountWebAuthnCredentialsByUser(ctx, uid(1))
	noErr(t, err)
	eq(t, "cred count", cnt, int64(2))
	noErr(t, q.UpdateWebAuthnCredentialCounter(ctx, store.UpdateWebAuthnCredentialCounterParams{CredentialID: "ca", Counter: 42}))
	c, err = q.GetWebAuthnCredential(ctx, "ca")
	noErr(t, err)
	eq(t, "counter", c.Counter, int64(42))
	n, err = q.DeleteWebAuthnCredential(ctx, store.DeleteWebAuthnCredentialParams{CredentialID: "ca", UserID: uid(2)})
	noErr(t, err)
	eq(t, "wrong user", n, int64(0))
	n, err = q.DeleteWebAuthnCredential(ctx, store.DeleteWebAuthnCredentialParams{CredentialID: "ca", UserID: uid(1)})
	noErr(t, err)
	eq(t, "deleted", n, int64(1))
	noErr(t, q.DeleteWebAuthnCredentialsByUser(ctx, uid(1)))
	cnt, err = q.CountWebAuthnCredentialsByUser(ctx, uid(1))
	noErr(t, err)
	eq(t, "none left", cnt, int64(0))
	cnt, err = q.CountWebAuthnCredentialsByUser(ctx, uid(2))
	noErr(t, err)
	eq(t, "other kept", cnt, int64(1))
	noErr(t, q.DeleteWebAuthnCredentialsByUser(ctx, uid(2)))

	// user delete
	n, err = q.DeleteUser(ctx, uid(1))
	noErr(t, err)
	eq(t, "user deleted", n, int64(1))
	n, err = q.DeleteUser(ctx, uid(1))
	noErr(t, err)
	eq(t, "user deleted again", n, int64(0))
}

func TestSessionsDevicesCodesRefresh(t *testing.T) {
	q, ctx := newQ(t)
	_, err := q.InsertUser(ctx, store.InsertUserParams{ID: uid(1), Username: "alice", CreatedAt: ts(0)})
	noErr(t, err)
	_, err = q.InsertUser(ctx, store.InsertUserParams{ID: uid(2), Username: "bob", CreatedAt: ts(0)})
	noErr(t, err)

	// devices
	dev := func(n byte, user pgtype.UUID, label string, lastUsed, exp, abs int) {
		d, err := q.InsertDevice(ctx, store.InsertDeviceParams{
			ID: uid(n), UserID: user, Label: label, CreatedAt: ts(0), LastUsedAt: ts(lastUsed),
			ExpiresAt: ts(exp), AbsoluteExpiresAt: ts(abs),
		})
		noErr(t, err)
		eq(t, "dev label", d.Label, label)
		eq(t, "dev revoked", d.RevokedAt.Valid, false)
		sameTime(t, "dev abs", d.AbsoluteExpiresAt, ts(abs))
	}
	dev(20, uid(1), "laptop", 10, 1000, 2000)
	dev(21, uid(1), "phone", 20, 1000, 2000)
	dev(22, uid(1), "expired", 5, 50, 2000)
	dev(23, uid(1), "abs-expired", 5, 1000, 60)
	dev(24, uid(1), "revoked", 5, 1000, 2000)
	dev(25, uid(2), "bobs", 5, 1000, 2000)
	noErr(t, q.RevokeDevice(ctx, store.RevokeDeviceParams{ID: uid(24), RevokedAt: ts(30)}))
	noErr(t, q.RevokeDevice(ctx, store.RevokeDeviceParams{ID: uid(24), RevokedAt: ts(99)})) // no-op, already revoked
	d, err := q.GetDeviceForUpdate(ctx, uid(24))
	noErr(t, err)
	sameTime(t, "revoked once", d.RevokedAt, ts(30))
	if _, err := q.GetDeviceForUpdate(ctx, uid(99)); err == nil {
		t.Fatal("expected no rows")
	}

	live, err := q.ListLiveDevicesByUser(ctx, store.ListLiveDevicesByUserParams{UserID: uid(1), ExpiresAt: ts(100)})
	noErr(t, err)
	eq(t, "live count", len(live), 2)
	eq(t, "live0", live[0].Label, "phone")
	eq(t, "live1", live[1].Label, "laptop")

	noErr(t, q.TouchDevice(ctx, store.TouchDeviceParams{ID: uid(20), LastUsedAt: ts(300), ExpiresAt: ts(1500)}))
	d, err = q.GetDeviceForUpdate(ctx, uid(20))
	noErr(t, err)
	sameTime(t, "touched", d.LastUsedAt, ts(300))
	sameTime(t, "touched exp", d.ExpiresAt, ts(1500))

	// device secrets
	noErr(t, q.InsertDeviceSecret(ctx, store.InsertDeviceSecretParams{TokenHash: "ds1", DeviceID: uid(20), CreatedAt: ts(0)}))
	sec, err := q.GetDeviceSecret(ctx, "ds1")
	noErr(t, err)
	eq(t, "secret device", sec.DeviceID, uid(20))
	eq(t, "not superseded", sec.SupersededAt.Valid, false)
	noErr(t, q.SupersedeDeviceSecret(ctx, store.SupersedeDeviceSecretParams{TokenHash: "ds1", SupersededAt: ts(40)}))
	sec, err = q.GetDeviceSecret(ctx, "ds1")
	noErr(t, err)
	sameTime(t, "superseded", sec.SupersededAt, ts(40))
	if _, err := q.GetDeviceSecret(ctx, "none"); err == nil {
		t.Fatal("expected no rows")
	}

	// sessions
	s1, err := q.InsertSession(ctx, store.InsertSessionParams{ID: uid(30), TokenHash: "sh1", UserID: uid(1), CreatedAt: ts(0), ExpiresAt: ts(500), DeviceID: uid(20)})
	noErr(t, err)
	eq(t, "session device", s1.DeviceID, uid(20))
	eq(t, "session revoked", s1.RevokedAt.Valid, false)
	_, err = q.InsertSession(ctx, store.InsertSessionParams{ID: uid(31), TokenHash: "sh2", UserID: uid(1), CreatedAt: ts(0), ExpiresAt: ts(500), DeviceID: uid(20)})
	noErr(t, err)
	s3, err := q.InsertSession(ctx, store.InsertSessionParams{ID: uid(32), TokenHash: "sh3", UserID: uid(2), CreatedAt: ts(0), ExpiresAt: ts(500)})
	noErr(t, err)
	eq(t, "no device", s3.DeviceID.Valid, false)
	got, err := q.GetSessionByHash(ctx, "sh1")
	noErr(t, err)
	eq(t, "session id", got.ID, uid(30))
	sameTime(t, "session exp", got.ExpiresAt, ts(500))
	if _, err := q.GetSessionByHash(ctx, "none"); err == nil {
		t.Fatal("expected no rows")
	}
	noErr(t, q.RevokeSession(ctx, store.RevokeSessionParams{ID: uid(30), RevokedAt: ts(60)}))
	noErr(t, q.RevokeSession(ctx, store.RevokeSessionParams{ID: uid(30), RevokedAt: ts(70)}))
	got, err = q.GetSessionByHash(ctx, "sh1")
	noErr(t, err)
	sameTime(t, "revoked once", got.RevokedAt, ts(60))
	noErr(t, q.RevokeSessionsByDevice(ctx, store.RevokeSessionsByDeviceParams{DeviceID: uid(20), RevokedAt: ts(80)}))
	got, err = q.GetSessionByHash(ctx, "sh2")
	noErr(t, err)
	sameTime(t, "revoked by device", got.RevokedAt, ts(80))
	got, err = q.GetSessionByHash(ctx, "sh1")
	noErr(t, err)
	sameTime(t, "earlier kept", got.RevokedAt, ts(60))
	got, err = q.GetSessionByHash(ctx, "sh3")
	noErr(t, err)
	eq(t, "other untouched", got.RevokedAt.Valid, false)

	// authorization codes
	noErr(t, q.InsertAuthorizationCode(ctx, store.InsertAuthorizationCodeParams{
		ID: uid(40), CodeHash: "ch", ClientID: "cli", UserID: uid(1), RedirectUri: "http://x/cb",
		CodeChallenge: "chal", CreatedAt: ts(0), ExpiresAt: ts(60), PeerID: uid(50),
	}))
	ac, err := q.GetAuthorizationCodeByHashForUpdate(ctx, "ch")
	noErr(t, err)
	eq(t, "code client", ac.ClientID, "cli")
	eq(t, "code redirect", ac.RedirectUri, "http://x/cb")
	eq(t, "code challenge", ac.CodeChallenge, "chal")
	eq(t, "code peer", ac.PeerID, uid(50))
	eq(t, "code consumed", ac.ConsumedAt.Valid, false)
	if _, err := q.GetAuthorizationCodeByHashForUpdate(ctx, "none"); err == nil {
		t.Fatal("expected no rows")
	}
	noErr(t, q.ConsumeAuthorizationCode(ctx, store.ConsumeAuthorizationCodeParams{ID: uid(40), ConsumedAt: ts(10)}))
	ac, err = q.GetAuthorizationCodeByHashForUpdate(ctx, "ch")
	noErr(t, err)
	sameTime(t, "code consumed", ac.ConsumedAt, ts(10))

	// refresh tokens
	rt := func(n byte, family byte, user pgtype.UUID, hash string, peer pgtype.UUID) {
		noErr(t, q.InsertRefreshToken(ctx, store.InsertRefreshTokenParams{
			ID: uid(n), FamilyID: uid(family), ClientID: "cli", TokenHash: hash, UserID: user,
			CreatedAt: ts(0), ExpiresAt: ts(100), AbsoluteExpiresAt: ts(1000), PeerID: peer,
		}))
	}
	rt(60, 70, uid(1), "r1", uid(50))
	rt(61, 70, uid(1), "r2", uid(50))
	rt(62, 71, uid(1), "r3", pgtype.UUID{})
	rt(63, 72, uid(2), "r4", uid(50))
	g, err := q.GetRefreshTokenByHashForUpdate(ctx, "r1")
	noErr(t, err)
	eq(t, "rt family", g.FamilyID, uid(70))
	eq(t, "rt peer", g.PeerID, uid(50))
	sameTime(t, "rt abs", g.AbsoluteExpiresAt, ts(1000))
	eq(t, "rt used", g.UsedAt.Valid, false)
	if _, err := q.GetRefreshTokenByHashForUpdate(ctx, "none"); err == nil {
		t.Fatal("expected no rows")
	}
	noErr(t, q.MarkRefreshTokenUsed(ctx, store.MarkRefreshTokenUsedParams{ID: uid(60), UsedAt: ts(5)}))
	g, err = q.GetRefreshTokenByHashForUpdate(ctx, "r1")
	noErr(t, err)
	sameTime(t, "rt used", g.UsedAt, ts(5))

	byUser, err := q.ListRefreshTokensByUser(ctx, uid(1))
	noErr(t, err)
	eq(t, "by user", len(byUser), 3)
	byFam, err := q.ListRefreshTokensByFamilyAndUser(ctx, store.ListRefreshTokensByFamilyAndUserParams{FamilyID: uid(70), UserID: uid(1)})
	noErr(t, err)
	eq(t, "by family", len(byFam), 2)
	byFam, err = q.ListRefreshTokensByFamilyAndUser(ctx, store.ListRefreshTokensByFamilyAndUserParams{FamilyID: uid(70), UserID: uid(2)})
	noErr(t, err)
	eq(t, "family other user", len(byFam), 0)

	fams, err := q.ListRefreshFamiliesByPeer(ctx, uid(50))
	noErr(t, err)
	eq(t, "families", len(fams), 2) // (70,alice) distinct, (72,bob)
	n, err := q.RevokeRefreshTokenFamily(ctx, store.RevokeRefreshTokenFamilyParams{FamilyID: uid(70), RevokedAt: ts(9)})
	noErr(t, err)
	eq(t, "revoked", n, int64(2))
	n, err = q.RevokeRefreshTokenFamily(ctx, store.RevokeRefreshTokenFamilyParams{FamilyID: uid(70), RevokedAt: ts(10)})
	noErr(t, err)
	eq(t, "revoked again", n, int64(0))
	fams, err = q.ListRefreshFamiliesByPeer(ctx, uid(50))
	noErr(t, err)
	eq(t, "families after revoke", len(fams), 1)
	eq(t, "family left", fams[0].FamilyID, uid(72))
	eq(t, "family user", fams[0].UserID, uid(2))

	// per-user cleanup
	_, err = q.DeleteRefreshTokensByUser(ctx, uid(1))
	noErr(t, err)
	byUser, err = q.ListRefreshTokensByUser(ctx, uid(1))
	noErr(t, err)
	eq(t, "refresh cleaned", len(byUser), 0)
	noErr(t, q.DeleteAuthorizationCodesByUser(ctx, uid(1)))
	if _, err := q.GetAuthorizationCodeByHashForUpdate(ctx, "ch"); err == nil {
		t.Fatal("code should be gone")
	}
	noErr(t, q.DeleteSessionsByUser(ctx, uid(1)))
	if _, err := q.GetSessionByHash(ctx, "sh1"); err == nil {
		t.Fatal("session should be gone")
	}
	if _, err := q.GetSessionByHash(ctx, "sh3"); err != nil {
		t.Fatal("other user's session must remain")
	}
	noErr(t, q.DeleteDevicesByUser(ctx, uid(1)))
	if _, err := q.GetDeviceForUpdate(ctx, uid(20)); err == nil {
		t.Fatal("device should be gone")
	}
}

func TestWithTx(t *testing.T) {
	pool := testkit.Database(t)
	ctx := context.Background()
	q := store.New(pool)

	tx, err := pool.Begin(ctx)
	noErr(t, err)
	_, err = q.WithTx(tx).InsertUser(ctx, store.InsertUserParams{ID: uid(1), Username: "rolled", CreatedAt: ts(0)})
	noErr(t, err)
	in, err := q.WithTx(tx).GetUserByID(ctx, uid(1))
	noErr(t, err)
	eq(t, "visible in tx", in.Username, "rolled")
	if _, err := q.GetUserByID(ctx, uid(1)); err == nil {
		t.Fatal("uncommitted row must be invisible outside the tx")
	}
	noErr(t, tx.Rollback(ctx))
	if _, err := q.GetUserByID(ctx, uid(1)); err == nil {
		t.Fatal("rolled back row must not exist")
	}

	tx, err = pool.Begin(ctx)
	noErr(t, err)
	_, err = q.WithTx(tx).InsertUser(ctx, store.InsertUserParams{ID: uid(2), Username: "kept", CreatedAt: ts(0)})
	noErr(t, err)
	noErr(t, tx.Commit(ctx))
	got, err := q.GetUserByID(ctx, uid(2))
	noErr(t, err)
	eq(t, "committed", got.Username, "kept")
}

// A canceled context makes every query path return its error branch.
func TestQueriesPropagateErrors(t *testing.T) {
	q, _ := newQ(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	u := uid(1)
	checks := map[string]error{}
	add := func(name string, err error) { checks[name] = err }

	_, err := q.ListSigningKeys(ctx)
	add("ListSigningKeys", err)
	_, err = q.ListServiceClients(ctx)
	add("ListServiceClients", err)
	_, err = q.ListCommissionedClientsByOwner(ctx, "o")
	add("ListCommissionedClientsByOwner", err)
	_, err = q.ListCommissionedTokensByOwner(ctx, "o")
	add("ListCommissionedTokensByOwner", err)
	_, err = q.ListLiveDevicesByUser(ctx, store.ListLiveDevicesByUserParams{UserID: u})
	add("ListLiveDevicesByUser", err)
	_, err = q.ListRefreshFamiliesByPeer(ctx, u)
	add("ListRefreshFamiliesByPeer", err)
	_, err = q.ListRefreshTokensByFamilyAndUser(ctx, store.ListRefreshTokensByFamilyAndUserParams{})
	add("ListRefreshTokensByFamilyAndUser", err)
	_, err = q.ListRefreshTokensByUser(ctx, u)
	add("ListRefreshTokensByUser", err)
	_, err = q.ListUserRoles(ctx, u)
	add("ListUserRoles", err)
	_, err = q.ListAllUserRoles(ctx)
	add("ListAllUserRoles", err)
	_, err = q.ListUsers(ctx)
	add("ListUsers", err)
	_, err = q.ListWebAuthnCredentialsByUser(ctx, u)
	add("ListWebAuthnCredentialsByUser", err)
	for name, err := range checks {
		if err == nil {
			t.Errorf("%s: expected an error from a canceled context", name)
		}
	}
}
