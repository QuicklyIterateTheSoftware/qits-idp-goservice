package domain_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/apigen"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

func domMint(t *testing.T, env *testkit.Env) domain.RegisterTokenMint {
	t.Helper()
	mint, err := env.RegisterTokens.Mint(context.Background(), "dev-client", domain.RegisterTokenTTL)
	if err != nil {
		t.Fatal(err)
	}
	return mint
}

// domEnded moves the end of a token to a second ago.
func domEnded(t *testing.T, env *testkit.Env, id uuid.UUID) {
	t.Helper()
	domExec(t, env.Pool, "UPDATE idp_register_token SET created_at = now() - interval '1 hour', expires_at = now() - interval '1 second' WHERE id = $1", id)
}

func domInvitation(t *testing.T, env *testkit.Env, id uuid.UUID) domain.Invitation {
	t.Helper()
	list, err := env.RegisterTokens.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range list {
		if i.ID == id {
			return i
		}
	}
	t.Fatalf("no invitation %s in the list", id)
	return domain.Invitation{}
}

// domReserved is the user id the token holds for whoever registers with it.
func domReserved(t *testing.T, env *testkit.Env, id uuid.UUID) (reserved uuid.UUID) {
	t.Helper()
	if err := env.Pool.QueryRow(context.Background(), "SELECT user_id FROM idp_register_token WHERE id = $1", id).Scan(&reserved); err != nil {
		t.Fatal(err)
	}
	return reserved
}

func domCount(t *testing.T, env *testkit.Env, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := env.Pool.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Criterion 1 of qits-5478. All refusals are the same, so they say nothing about the token.
func TestAnEndedInvitationRegistersNobody(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	expired, revoked, used := domMint(t, env), domMint(t, env), domMint(t, env)
	domEnded(t, env, expired.ID)
	if err := env.RegisterTokens.Revoke(ctx, revoked.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := env.Registrations.WithToken(ctx, used.Token, "first", nil, false); err != nil {
		t.Fatal(err)
	}
	said := map[string]bool{}
	for name, token := range map[string]string{"expired": expired.Token, "revoked": revoked.Token, "used": used.Token, "unknown": "nope"} {
		_, _, err := env.Registrations.WithToken(ctx, token, "somebody", nil, false)
		domWant(t, err, "invalid_credentials")
		said[err.Error()] = true
		err = env.RegisterTokens.CheckOpen(ctx, token)
		domWant(t, err, "invalid_credentials")
		said[err.Error()] = true
		if domCount(t, env, "SELECT count(*) FROM idp_user WHERE username = 'somebody'") != 0 {
			t.Fatalf("an %s token registered somebody", name)
		}
	}
	if len(said) != 1 {
		t.Errorf("the refusals differ: %v", said)
	}
	for id, want := range map[uuid.UUID]apigen.RegisterTokenState{
		expired.ID: apigen.RegisterTokenStateExpired, revoked.ID: apigen.RegisterTokenStateRevoked, used.ID: apigen.RegisterTokenStateUsed,
	} {
		if got := domInvitation(t, env, id).State; got != want {
			t.Errorf("state = %s, want %s", got, want)
		}
		domWant(t, env.RegisterTokens.Revoke(ctx, id, "admin"), "conflict")
	}
	domWant(t, env.RegisterTokens.Revoke(ctx, uuid.New(), "admin"), "not_found")
}

func TestHowLongAnInvitationMayLast(t *testing.T) {
	env := domEnv(t)
	for ttl, ok := range map[time.Duration]bool{
		time.Minute: true, 24 * time.Hour: true, 7 * 24 * time.Hour: true,
		-time.Hour: false, 0: false, time.Minute - 1: false, 7*24*time.Hour + 1: false,
	} {
		mint, err := env.RegisterTokens.Mint(context.Background(), "a", ttl)
		if !ok {
			domWant(t, err, "invalid_request")
		} else if err != nil || mint.ExpiresAt.Sub(mint.CreatedAt) != ttl {
			t.Errorf("%s: %s to %s, %v", ttl, mint.CreatedAt, mint.ExpiresAt, err)
		}
	}
}

func TestOneInvitationRegistersOnePersonOfManyAtOnce(t *testing.T) {
	env := domEnv(t)
	mint := domMint(t, env)
	reserved := domReserved(t, env, mint.ID)
	const people = 8
	errs := make([]error, people)
	var wg sync.WaitGroup
	for i := range people {
		wg.Go(func() {
			_, _, errs[i] = env.Registrations.WithToken(context.Background(), mint.Token, fmt.Sprintf("racer-%d", i), nil, false)
		})
	}
	wg.Wait()
	won := 0
	for _, err := range errs {
		if err == nil {
			won++
		} else {
			domWant(t, err, "invalid_credentials")
		}
	}
	if n := domCount(t, env, "SELECT count(*) FROM idp_user"); won != 1 || n != 1 {
		t.Errorf("%d registrations succeeded and %d users exist, want 1 and 1", won, n)
	}
	if domCount(t, env, "SELECT count(*) FROM idp_user WHERE id = $1", reserved) != 1 {
		t.Error("the user does not have the id the token reserved")
	}
}

func TestAnInvitedPersonGetsTheReservedID(t *testing.T) {
	env := domEnv(t)
	first, second := domMint(t, env), domMint(t, env)
	reserved := domReserved(t, env, first.ID)
	if reserved == domReserved(t, env, second.ID) {
		t.Fatal("two tokens reserve the same id")
	}
	made, _, err := env.Registrations.WithToken(context.Background(), first.Token, "alice", nil, false)
	if err != nil || made.Account.UserID != reserved {
		t.Fatalf("user = %s, want the reserved %s: %v", made.Account.UserID, reserved, err)
	}
	if got := domInvitation(t, env, first.ID); got.CreatedUserID == nil || *got.CreatedUserID != reserved {
		t.Errorf("the token names %v", got.CreatedUserID)
	}
}

// Of a registration and a revocation at once, exactly one wins, and the list says which.
func TestARevocationAndARegistrationAtOnce(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	for i := range 20 {
		mint, name := domMint(t, env), fmt.Sprintf("racer-%d", i)
		var registered, revoked error
		var wg sync.WaitGroup
		wg.Go(func() { _, _, registered = env.Registrations.WithToken(ctx, mint.Token, name, nil, false) })
		wg.Go(func() {
			time.Sleep(time.Duration(i) * 5 * time.Millisecond) // a registration takes about 60 ms
			revoked = env.RegisterTokens.Revoke(ctx, mint.ID, "admin")
		})
		wg.Wait()
		want := apigen.RegisterTokenStateUsed
		if registered != nil {
			want = apigen.RegisterTokenStateRevoked
			domWant(t, registered, "invalid_credentials")
		} else {
			domWant(t, revoked, "conflict")
		}
		users := domCount(t, env, "SELECT count(*) FROM idp_user WHERE username = $1", name)
		if got := domInvitation(t, env, mint.ID).State; got != want || (users == 1) != (registered == nil) {
			t.Fatalf("round %d: %s, %d users; registered: %v, revoked: %v", i, got, users, registered, revoked)
		}
	}
}

// Whoever waited for the row judges the token as it is after the wait.
func TestATokenThatEndsWhileARegistrationWaits(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	for name, end := range map[string]string{
		"revoked": "UPDATE idp_register_token SET revoked_at = now(), revoked_by = 'a' WHERE id = $1",
		"expired": "UPDATE idp_register_token SET expires_at = clock_timestamp() WHERE id = $1",
	} {
		mint := domMint(t, env)
		tx, err := env.Pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, end, mint.ID); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, _, err := env.Registrations.WithToken(ctx, mint.Token, "waiter", nil, false)
			done <- err
		}()
		for deadline := time.Now().Add(10 * time.Second); domCount(t, env, "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE '%LockRegisterToken%' AND datname = current_database()") == 0; {
			if time.Now().After(deadline) {
				t.Fatal("the registration does not wait for the row")
			}
			time.Sleep(5 * time.Millisecond)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-done; domCode(err) != "invalid_credentials" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The release before qits-5478 looks at consumed_at alone, and mints without an end. It runs beside this
// one during a deployment, and again after a rollback. These are its statements.
func TestTheReleaseBeforeRegistersNobodyWithAnEndedToken(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	reg := domRegister(t, env, "alice")
	const consume = "UPDATE idp_register_token SET consumed_at = $2, created_user_id = $3 WHERE id = $1"

	expired, revoked, open := domMint(t, env), domMint(t, env), domMint(t, env)
	domEnded(t, env, expired.ID)
	if err := env.RegisterTokens.Revoke(ctx, revoked.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	for id, check := range map[uuid.UUID]string{expired.ID: "spent_before_end", revoked.ID: "spent_or_revoked"} {
		if _, err := env.Pool.Exec(ctx, consume, id, time.Now(), reg.Account.UserID); err == nil || !strings.Contains(err.Error(), check) {
			t.Errorf("want the check %s, got %v", check, err)
		}
	}
	domExec(t, env.Pool, consume, open.ID, time.Now(), reg.Account.UserID)
	if domReserved(t, env, open.ID) == reg.Account.UserID {
		t.Error("that release does not know the reserved id")
	}
	if got := domInvitation(t, env, open.ID); got.CreatedUserID == nil || *got.CreatedUserID != reg.Account.UserID {
		t.Errorf("the user that release made: %v", got.CreatedUserID)
	}
	if got := domInvitation(t, env, open.ID); got.State != apigen.RegisterTokenStateUsed || got.CreatedUsername == nil || *got.CreatedUsername != "alice" {
		t.Errorf("spent by the release before: %+v", got)
	}

	id := uuid.New()
	domExec(t, env.Pool, `INSERT INTO idp_register_token (id, token_hash, minted_by, created_at, consumed_at, created_user_id)
		VALUES ($1, 'h', 'old', now(), NULL, NULL)`, id)
	if domReserved(t, env, id) == uuid.Nil {
		t.Error("minted by the release before, it reserves no id")
	}
	if left := time.Until(domInvitation(t, env, id).ExpiresAt); left < 167*time.Hour || left > 169*time.Hour {
		t.Errorf("minted by the release before, it lasts %s, want 7 days", left)
	}
}

// Criterion 3: maker, state and the user it made, whose name stays when the user is deleted.
func TestTheListIsTheRecord(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	domRegister(t, env, "stays") // the last admin cannot be deleted
	admin := domRegister(t, env, "admin")
	by := "user:" + admin.Account.UserID.String()
	mint, err := env.RegisterTokens.Mint(ctx, by, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	made, _, err := env.Registrations.WithToken(ctx, mint.Token, "bob", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	got := domInvitation(t, env, mint.ID)
	if got.MintedBy != by || got.MintedByName != "admin" || got.State != apigen.RegisterTokenStateUsed || got.ConsumedAt == nil ||
		got.CreatedUserID == nil || *got.CreatedUserID != made.Account.UserID || got.CreatedUsername == nil || *got.CreatedUsername != "bob" {
		t.Errorf("used: %+v", got)
	}
	taken := domMint(t, env)
	if err := env.RegisterTokens.Revoke(ctx, taken.ID, by); err != nil {
		t.Fatal(err)
	}
	if got := domInvitation(t, env, taken.ID); got.MintedByName != "dev-client" || got.RevokedAt == nil || *got.RevokedBy != by || *got.RevokedByName != "admin" {
		t.Errorf("revoked: %+v", got)
	}
	for _, name := range []string{"bob", "admin"} {
		if err := env.Users.Delete(ctx, name, nil, "test"); err != nil {
			t.Fatal(err)
		}
	}
	got = domInvitation(t, env, mint.ID)
	if got.MintedByName != by || got.CreatedUserID != nil || got.CreatedUsername == nil || *got.CreatedUsername != "bob" || got.State != apigen.RegisterTokenStateUsed {
		t.Errorf("after the users are deleted: %+v", got)
	}
	list, err := env.RegisterTokens.List(ctx)
	if err != nil || len(list) != 4 || list[0].ID != taken.ID {
		t.Errorf("newest first: %v %v", list, err)
	}
}

// domAdmin registers an admin and answers how the tokens they make name them.
func domAdmin(t *testing.T, env *testkit.Env, name string) string {
	t.Helper()
	reg, _, err := env.Registrations.WithToken(context.Background(), domMint(t, env).Token, name, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	return "user:" + reg.Account.UserID.String()
}

// domRefused wants that nobody can register with the token.
func domRefused(t *testing.T, env *testkit.Env, what, token string) {
	t.Helper()
	ctx := context.Background()
	domWant(t, env.RegisterTokens.CheckOpen(ctx, token), "invalid_credentials")
	_, _, err := env.Registrations.WithToken(ctx, token, "back-again", nil, false)
	domWant(t, err, "invalid_credentials")
	if n := domCount(t, env, "SELECT count(*) FROM idp_user WHERE username = 'back-again'"); n != 0 {
		t.Errorf("%s: registered", what)
	}
}

// A removed admin must not come back with a token they made before.
func TestTheTokensOfADeletedAdminRegisterNobody(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	ctx := context.Background()
	alice, bob := domAdmin(t, env, "alice"), domAdmin(t, env, "bob")
	mint := func(by string) domain.RegisterTokenMint {
		t.Helper()
		m, err := env.RegisterTokens.Mint(ctx, by, domain.RegisterTokenTTL)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	open, used, ofBob := mint(alice), mint(alice), mint(bob)
	if _, _, err := env.Registrations.WithToken(ctx, used.Token, "carol", nil, false); err != nil {
		t.Fatal(err)
	}

	if err := env.Users.Delete(ctx, "alice", nil, bob); err != nil {
		t.Fatal(err)
	}
	domRefused(t, env, "a token of a deleted admin", open.Token)
	if i := domInvitation(t, env, open.ID); i.State != apigen.RegisterTokenStateRevoked || i.RevokedByName == nil || *i.RevokedByName != "bob" {
		t.Errorf("the open one: %+v", i)
	}
	if i := domInvitation(t, env, used.ID); i.State != apigen.RegisterTokenStateUsed {
		t.Errorf("the used one: %+v", i)
	}
	if _, _, err := env.Registrations.WithToken(ctx, ofBob.Token, "dave", nil, false); err != nil {
		t.Errorf("the token of another admin: %v", err)
	}
	// A request of theirs that was let in before the deletion may still mint.
	domRefused(t, env, "a token minted after the deletion", mint(alice).Token)
}

// Nothing here takes a role away yet, but the database can, and the release before deletes a user
// without a look at their tokens.
func TestATokenCountsOnlyWhileItsMakerIsAnAdmin(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	mint, err := env.RegisterTokens.Mint(context.Background(), domAdmin(t, env, "alice"), domain.RegisterTokenTTL)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.RegisterTokens.CheckOpen(context.Background(), mint.Token); err != nil {
		t.Fatalf("while they are an admin: %v", err)
	}
	domExec(t, env.Pool, "DELETE FROM idp_user_role WHERE role = 'qits:admin' AND user_id = (SELECT id FROM idp_user WHERE username = 'alice')")
	domRefused(t, env, "a token of somebody who is no admin any more", mint.Token)
}

func TestTheRecordKeepsANameTheReleaseBeforeDidNotWrite(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	ctx := context.Background()
	domRegister(t, env, "stays") // the last admin cannot be deleted
	mint := domMint(t, env)
	if _, _, err := env.Registrations.WithToken(ctx, mint.Token, "alice", nil, false); err != nil {
		t.Fatal(err)
	}
	domExec(t, env.Pool, "UPDATE idp_register_token SET created_username = NULL WHERE id = $1", mint.ID)
	if err := env.Users.Delete(ctx, "alice", nil, "test"); err != nil {
		t.Fatal(err)
	}
	if i := domInvitation(t, env, mint.ID); i.CreatedUserID != nil || i.CreatedUsername == nil || *i.CreatedUsername != "alice" {
		t.Errorf("after the deletion: %+v", i)
	}
}
