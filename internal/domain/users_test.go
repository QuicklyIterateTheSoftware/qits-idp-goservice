package domain_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-eventstream-golib"
	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

type domFailingPublisher struct{ calls int }

func (p *domFailingPublisher) Publish(context.Context, eventstream.Event) (string, error) {
	p.calls++
	return "", errors.New("bus down")
}

func domPasskey(id string) *domain.NewPasskey {
	return &domain.NewPasskey{CredentialID: id, AAGUID: uuid.New(), PublicKeySPKI: []byte{1, 2, 3}, PublicKeyAlgorithm: -7}
}

func TestAccountHasRoleAndValidateUsername(t *testing.T) {
	a := domain.Account{Roles: []string{idpcrypto.RoleAdmin}}
	if !a.HasRole(idpcrypto.RoleAdmin) || a.HasRole(idpcrypto.RoleSystem) {
		t.Fatal("HasRole wrong")
	}
	if u, err := domain.ValidateUsername("  alice "); err != nil || u != "alice" {
		t.Fatalf("ValidateUsername = %q %v", u, err)
	}
	for _, bad := range []string{"", "   ", strings.Repeat("a", 129), "a\tb"} {
		_, err := domain.ValidateUsername(bad)
		domWant(t, err, "invalid_request")
	}
}

// Registration with a register token (UserAdministrationTest#anAdminSessionMintsARegisterTokenThatInvitesTheNextPerson).
func TestRegistrationsWithToken(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()

	mint, err := env.RegisterTokens.Mint(ctx, "admin", domain.RegisterTokenTTL)
	if err != nil {
		t.Fatal(err)
	}
	if rec, ok, err := env.RegisterTokens.ByID(ctx, mint.ID); err != nil || !ok || rec.ConsumedAt != nil || rec.CreatedUserID != nil {
		t.Fatalf("unspent record = %+v %v %v", rec, ok, err)
	}
	if err := env.RegisterTokens.CheckOpen(ctx, mint.Token); err != nil {
		t.Fatalf("check open = %v", err)
	}

	_, known, err := env.Registrations.WithToken(ctx, mint.Token, " ", nil, false)
	if domCode(err) != "invalid_request" || !known {
		t.Fatalf("blank username: %v %v", known, err)
	}
	_, known, err = env.Registrations.WithToken(ctx, "", "alice", nil, false)
	if domCode(err) != "invalid_credentials" || known {
		t.Fatalf("blank token: %v %v", known, err)
	}
	_, known, err = env.Registrations.WithToken(ctx, "unknown", "alice", nil, false)
	if domCode(err) != "invalid_credentials" || known {
		t.Fatalf("unknown token: %v %v", known, err)
	}

	reg, known, err := env.Registrations.WithToken(ctx, mint.Token, " alice ", nil, false)
	if err != nil || !known {
		t.Fatal(err)
	}
	if reg.Account.Username != "alice" || reg.GeneratedPassword == nil || reg.SessionToken == "" ||
		!domEqual(reg.Account.Roles, domain.BootstrapRoles) {
		t.Fatalf("registration = %+v", reg)
	}
	if _, _, ok, _ := env.Users.AuthenticatePassword(ctx, "alice", *reg.GeneratedPassword); !ok {
		t.Fatal("the generated password does not authenticate")
	}
	if _, _, live, _ := env.Sessions.Introspect(ctx, reg.SessionToken); !live {
		t.Fatal("the registration session is not live")
	}

	// the token is spent
	_, known, err = env.Registrations.WithToken(ctx, mint.Token, "bob", nil, false)
	if domCode(err) != "invalid_credentials" || !known {
		t.Fatalf("spent token: %v %v", known, err)
	}
	rec, _, _ := env.RegisterTokens.ByID(ctx, mint.ID)
	if rec.ConsumedAt == nil || rec.CreatedUserID == nil || *rec.CreatedUserID != reg.Account.UserID {
		t.Fatalf("spent record = %+v", rec)
	}
	for _, token := range []string{mint.Token, "", "nope"} {
		domWant(t, env.RegisterTokens.CheckOpen(ctx, token), "invalid_credentials")
	}
	if _, ok, err := env.RegisterTokens.ByID(ctx, uuid.New()); ok || err != nil {
		t.Fatalf("unknown id = %v %v", ok, err)
	}

	// a taken username
	m2, _ := env.RegisterTokens.Mint(ctx, "admin", domain.RegisterTokenTTL)
	_, _, err = env.Registrations.WithToken(ctx, m2.Token, "alice", nil, false)
	domWant(t, err, "invalid_request")

	// a passkey registration has no password
	pk := domPasskey("cred-1")
	reg2, _, err := env.Registrations.WithToken(ctx, m2.Token, "carol", pk, false)
	if err != nil || reg2.GeneratedPassword != nil {
		t.Fatalf("passkey registration = %+v %v", reg2, err)
	}
	if _, known, ok, _ := env.Users.AuthenticatePassword(ctx, "carol", "anything"); !known || ok {
		t.Fatal("a passkey-only account authenticated with a password")
	}
	// the same credential twice
	m3, _ := env.RegisterTokens.Mint(ctx, "admin", domain.RegisterTokenTTL)
	_, _, err = env.Registrations.WithToken(ctx, m3.Token, "dave", pk, false)
	domWant(t, err, "invalid_request")
}

func TestRegistrationsFailures(t *testing.T) {
	ctx := context.Background()
	steps := []struct{ table, op string }{
		{"idp_user", "INSERT"},
		{"idp_webauthn_credential", "INSERT"},
		{"idp_user_role", "INSERT"},
		{"idp_register_token", "UPDATE"},
		{"idp_session", "INSERT"},
	}
	for _, s := range steps {
		t.Run(s.table+" "+s.op, func(t *testing.T) {
			env := domEnv(t)
			mint, _ := env.RegisterTokens.Mint(ctx, "admin", domain.RegisterTokenTTL)
			domRefuse(t, env.Pool, s.table, s.op)
			_, _, err := env.Registrations.WithToken(ctx, mint.Token, "alice", domPasskey("c-"+s.table), false)
			if domCode(err) != "other" {
				t.Fatalf("err = %v", err)
			}
		})
	}
	t.Run("a closed pool", func(t *testing.T) {
		pool := domClosedPool(t)
		if _, _, err := domain.NewRegistrations(pool, 0).WithToken(ctx, "t", "alice", nil, false); domCode(err) != "other" {
			t.Fatalf("register: %v", err)
		}
		rt := domain.NewRegisterTokens(pool)
		if _, err := rt.Mint(ctx, "a", domain.RegisterTokenTTL); err == nil {
			t.Fatal("mint succeeded")
		}
		if _, _, err := rt.ByID(ctx, uuid.New()); err == nil {
			t.Fatal("ByID succeeded")
		}
		if err := rt.CheckOpen(ctx, "t"); domCode(err) != "other" {
			t.Fatalf("CheckOpen: %v", err)
		}
		if _, err := rt.List(ctx); err == nil {
			t.Fatal("List succeeded")
		}
		if err := rt.Revoke(ctx, uuid.New(), "a"); domCode(err) != "other" {
			t.Fatalf("Revoke: %v", err)
		}
	})
}

func TestUsersLookupAndPassword(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	reg := domRegister(t, env, "bob")
	domExec(t, env.Pool, "INSERT INTO idp_user_role (user_id, role, created_at) VALUES ($1, 'qits:a-first', now())", reg.Account.UserID)
	domRegister(t, env, "alice")

	acct, ok, err := env.Users.ByID(ctx, reg.Account.UserID)
	if err != nil || !ok || acct.Username != "bob" || !domEqual(acct.Roles, []string{"qits:a-first", idpcrypto.RoleAdmin}) {
		t.Fatalf("ByID = %+v %v %v", acct, ok, err)
	}
	acct, ok, err = env.Users.ByUsername(ctx, "bob")
	if err != nil || !ok || acct.UserID != reg.Account.UserID {
		t.Fatalf("ByUsername = %+v %v %v", acct, ok, err)
	}
	if _, ok, err := env.Users.ByID(ctx, uuid.New()); ok || err != nil {
		t.Fatal("unknown id found")
	}
	if _, ok, err := env.Users.ByUsername(ctx, "nobody"); ok || err != nil {
		t.Fatal("unknown name found")
	}

	// anAdminListsEveryUserSortedByNameWithRolesAndNoCredential
	list, err := env.Users.List(ctx)
	if err != nil || len(list) != 2 || list[0].Username != "alice" || list[1].Username != "bob" || len(list[1].Roles) != 2 {
		t.Fatalf("list = %+v %v", list, err)
	}

	for _, c := range []struct{ user, pw string }{{"", "x"}, {"bob", ""}, {"nobody", "x"}} {
		if _, known, ok, err := env.Users.AuthenticatePassword(ctx, c.user, c.pw); known || ok || err != nil {
			t.Fatalf("authenticate(%q,%q) = %v %v %v", c.user, c.pw, known, ok, err)
		}
	}
	if _, known, ok, _ := env.Users.AuthenticatePassword(ctx, "bob", "wrong"); !known || ok {
		t.Fatal("a wrong password authenticated")
	}

	domWant(t, env.Users.SetPassword(ctx, reg.Account.UserID, ""), "invalid_request")
	domWant(t, env.Users.SetPassword(ctx, uuid.New(), "pw"), "invalid_credentials")
	if err := env.Users.SetPassword(ctx, reg.Account.UserID, "new-password"); err != nil {
		t.Fatal(err)
	}
	got, known, ok, err := env.Users.AuthenticatePassword(ctx, " bob ", "new-password")
	if err != nil || !known || !ok || got.UserID != reg.Account.UserID {
		t.Fatalf("authenticate = %+v %v %v %v", got, known, ok, err)
	}

	t.Run("roles that cannot be read are an error", func(t *testing.T) {
		domExec(t, env.Pool, "DROP TABLE idp_user_role CASCADE")
		if _, _, err := env.Users.ByID(ctx, reg.Account.UserID); err == nil {
			t.Fatal("ByID succeeded")
		}
		if _, _, err := env.Users.ByUsername(ctx, "bob"); err == nil {
			t.Fatal("ByUsername succeeded")
		}
		if _, _, _, err := env.Users.AuthenticatePassword(ctx, "bob", "new-password"); err == nil {
			t.Fatal("AuthenticatePassword succeeded")
		}
		if _, err := env.Users.List(ctx); err == nil {
			t.Fatal("List succeeded")
		}
	})
	t.Run("a closed pool", func(t *testing.T) {
		u := domain.NewUsers(domClosedPool(t), nil, nil)
		if _, _, err := u.ByID(ctx, uuid.New()); err == nil {
			t.Fatal("ByID succeeded")
		}
		if _, _, err := u.ByUsername(ctx, "x"); err == nil {
			t.Fatal("ByUsername succeeded")
		}
		if _, _, _, err := u.AuthenticatePassword(ctx, "x", "y"); err == nil {
			t.Fatal("AuthenticatePassword succeeded")
		}
		if err := u.SetPassword(ctx, uuid.New(), "pw"); domCode(err) != "other" {
			t.Fatalf("SetPassword: %v", err)
		}
		if _, err := u.List(ctx); err == nil {
			t.Fatal("List succeeded")
		}
		if err := u.Delete(ctx, "x", nil, "test"); domCode(err) != "other" {
			t.Fatalf("Delete: %v", err)
		}
		if err := u.AddPasskey(ctx, uuid.New(), *domPasskey("x")); domCode(err) != "other" {
			t.Fatalf("AddPasskey: %v", err)
		}
		if _, _, err := u.GetPasskey(ctx, "x"); err == nil {
			t.Fatal("GetPasskey succeeded")
		}
		if _, err := u.ListPasskeys(ctx, uuid.New()); err == nil {
			t.Fatal("ListPasskeys succeeded")
		}
		if err := u.RemovePasskey(ctx, uuid.New(), "x"); domCode(err) != "other" {
			t.Fatalf("RemovePasskey: %v", err)
		}
	})
}

// domFullUser registers name and gives it one row in every table a delete must clear.
func domFullUser(t *testing.T, env *testkit.Env, name string) domain.RegistrationResult {
	t.Helper()
	ctx := context.Background()
	reg := domRegister(t, env, name)
	if _, err := env.Devices.Remember(ctx, reg.Account, "Firefox"); err != nil {
		t.Fatal(err)
	}
	signIn(t, env, env.Cfg.CLIClient, name+"-cli", "http://127.0.0.1:9/cb", nil) // another user, unaffected
	code, err := env.Workstations.Authorize(ctx, env.Cfg.CLIClient, reg.Account.UserID, "http://127.0.0.1:9/cb", challenge(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.Workstations.Authorize(ctx, env.Cfg.CLIClient, reg.Account.UserID, "http://127.0.0.1:9/cb", challenge(), nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := env.Workstations.ExchangeCode(ctx, env.Cfg.CLIClient, code, "http://127.0.0.1:9/cb", verifier); err != nil {
		t.Fatal(err)
	}
	if err := env.Users.AddPasskey(ctx, reg.Account.UserID, *domPasskey(name + "-cred")); err != nil {
		t.Fatal(err)
	}
	return reg
}

// UserAdministrationTest#deletingAUserRemovesItsSessionsRolesFactorsAndTokens; UserDeletedPublishTest.
func TestUsersDelete(t *testing.T) {
	ctx := context.Background()
	env := domEnv(t)
	admin := domRegister(t, env, "admin")
	victim := domFullUser(t, env, "victim")
	env.Publisher.Events = nil

	// anUnknownUserPublishesNothing; anAdminCannotDeleteThemselves / theRefusedSelfDeletePublishesNothing
	domWant(t, env.Users.Delete(ctx, "nobody", &admin.Account.UserID, "test"), "not_found")
	domWant(t, env.Users.Delete(ctx, "admin", &admin.Account.UserID, "test"), "conflict")
	if len(env.Publisher.Events) != 0 {
		t.Fatalf("a refused delete published %+v", env.Publisher.Events)
	}

	if err := env.Users.Delete(ctx, "victim", &admin.Account.UserID, "test"); err != nil {
		t.Fatal(err)
	}
	if len(env.Publisher.Events) != 1 || env.Publisher.Events[0].Name != "UserDeleted" {
		t.Fatalf("published = %+v", env.Publisher.Events)
	}
	payload, _ := json.Marshal(env.Publisher.Events[0].Payload)
	var p struct{ UserID, Username string }
	_ = json.Unmarshal(payload, &p)
	if p.UserID != victim.Account.UserID.String() || p.Username != "victim" {
		t.Fatalf("payload = %s", payload)
	}
	for _, table := range []string{"idp_session", "idp_device", "idp_authorization_code", "idp_workstation_refresh_token", "idp_webauthn_credential", "idp_user_role", "idp_user"} {
		col := "user_id"
		if table == "idp_user" {
			col = "id"
		}
		var n int
		if err := env.Pool.QueryRow(ctx, "SELECT count(*) FROM "+table+" WHERE "+col+" = $1", victim.Account.UserID).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s rows left: %d (%v)", table, n, err)
		}
	}

	t.Run("a failed publish does not fail the delete", func(t *testing.T) {
		pub := &domFailingPublisher{}
		reg := domRegister(t, env, "p1")
		if err := domain.NewUsers(env.Pool, pub, domLog()).Delete(ctx, "p1", nil, "test"); err != nil || pub.calls != 1 {
			t.Fatalf("delete = %v, calls %d", err, pub.calls)
		}
		_ = reg
		domRegister(t, env, "p2")
		if err := domain.NewUsers(env.Pool, nil, nil).Delete(ctx, "p2", nil, "test"); err != nil {
			t.Fatal(err)
		}
	})

	steps := []struct{ table, op string }{
		{"idp_register_token", "UPDATE"},
		{"idp_session", "DELETE"},
		{"idp_device", "DELETE"},
		{"idp_authorization_code", "DELETE"},
		{"idp_workstation_refresh_token", "DELETE"},
		{"idp_webauthn_credential", "DELETE"},
		{"idp_user_role", "DELETE"},
		{"idp_user", "DELETE"},
	}
	for _, s := range steps {
		t.Run("a refused "+s.op+" on "+s.table, func(t *testing.T) {
			e := domEnv(t)
			domFullUser(t, e, "v")
			domRefuse(t, e.Pool, s.table, s.op)
			if err := e.Users.Delete(ctx, "v", nil, "test"); domCode(err) != "other" {
				t.Fatalf("delete = %v", err)
			}
			if len(e.Publisher.Events) != 0 {
				t.Fatal("a failed delete published")
			}
		})
	}
}

func TestUsersPasskeys(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	pwUser := domRegister(t, env, "pw")
	m, _ := env.RegisterTokens.Mint(ctx, "a", domain.RegisterTokenTTL)
	pkUser, _, err := env.Registrations.WithToken(ctx, m.Token, "pk", domPasskey("pk-1"), false)
	if err != nil {
		t.Fatal(err)
	}

	if err := env.Users.AddPasskey(ctx, pwUser.Account.UserID, *domPasskey("pw-1")); err != nil {
		t.Fatal(err)
	}
	domWant(t, env.Users.AddPasskey(ctx, pwUser.Account.UserID, *domPasskey("pw-1")), "invalid_request")

	got, ok, err := env.Users.GetPasskey(ctx, "pw-1")
	if err != nil || !ok || got.UserID != pwUser.Account.UserID || got.PublicKeyAlgorithm != -7 {
		t.Fatalf("GetPasskey = %+v %v %v", got, ok, err)
	}
	if _, ok, err := env.Users.GetPasskey(ctx, "none"); ok || err != nil {
		t.Fatal("an unknown passkey was found")
	}
	if err := env.Users.RecordPasskeyCounter(ctx, "pw-1", 42); err != nil {
		t.Fatal(err)
	}
	list, err := env.Users.ListPasskeys(ctx, pwUser.Account.UserID)
	if err != nil || len(list) != 1 || list[0].Counter != 42 {
		t.Fatalf("ListPasskeys = %+v %v", list, err)
	}

	domWant(t, env.Users.RemovePasskey(ctx, uuid.New(), "pw-1"), "not_found")
	domWant(t, env.Users.RemovePasskey(ctx, pwUser.Account.UserID, "none"), "not_found")
	domWant(t, env.Users.RemovePasskey(ctx, pwUser.Account.UserID, "pk-1"), "not_found")
	// the last passkey of an account without a password stays
	domWant(t, env.Users.RemovePasskey(ctx, pkUser.Account.UserID, "pk-1"), "conflict")
	if err := env.Users.RemovePasskey(ctx, pwUser.Account.UserID, "pw-1"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := env.Users.GetPasskey(ctx, "pw-1"); ok {
		t.Fatal("a removed passkey remains")
	}

	t.Run("a refused delete is an error", func(t *testing.T) {
		_ = env.Users.AddPasskey(ctx, pwUser.Account.UserID, *domPasskey("pw-2"))
		domRefuse(t, env.Pool, "idp_webauthn_credential", "DELETE")
		if err := env.Users.RemovePasskey(ctx, pwUser.Account.UserID, "pw-2"); domCode(err) != "other" {
			t.Fatalf("remove = %v", err)
		}
	})
}
