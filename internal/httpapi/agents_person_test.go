package httpapi_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
)

const usersDoor = "/idp/api/users/"

// adminAgentOf is adminAgent for an agent that works for person (qits-5568).
func (e *admEnv) adminAgentOf(person uuid.UUID) admResp {
	e.t.Helper()
	return e.workspacesToken(`{"contextKind":"workspace-admin","contextId":"agent-` + adminAgentID +
		`","claims":{"project":"p-1","agent":"` + adminAgentID + `","agent_id":"` + adminAgentID + `"},"userId":"` + person.String() + `"}`)
}

func (e *admEnv) count(sql string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.Pool.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		e.t.Fatalf("%s: %v", sql, err)
	}
	return n
}

// deleting asks for a user's deletion beside the test.
func (e *admEnv) deleting(name string, by admOpt) <-chan admResp {
	out := make(chan admResp, 1)
	go func() { out <- e.do(http.MethodDelete, usersDoor+name, "", by) }()
	return out
}

// waitsAt returns once the statement of a request waits for a lock. It fails when the request is answered
// instead.
func (e *admEnv) waitsAt(statement string, answer <-chan admResp) {
	e.t.Helper()
	for deadline := time.Now().Add(30 * time.Second); ; {
		select {
		case r := <-answer:
			e.t.Fatalf("answered %d without a wait at %s: %s", r.status, statement, r.raw)
		case <-time.After(5 * time.Millisecond):
		}
		if e.count(`SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND datname = current_database()
			AND query LIKE '%name: ' || $1 || ' :%'`, statement) > 0 {
			return
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("nobody waits at %s", statement)
		}
	}
}

// Criterion 1.
func TestTheLastAdminStays(t *testing.T) {
	e := admStart(t)
	_, first := e.person("first-", idpcrypto.RoleAdmin)
	_, plain := e.person("plain-")
	agent, service := admBearer(e.adminAgent().str("token")), admAuth(e.sysBasic())
	refused := func(name string) {
		t.Helper()
		e.Publisher.Take()
		for who, by := range map[string]admOpt{"an admin agent": agent, "a service client": service} {
			r := e.do(http.MethodDelete, usersDoor+name, "", by)
			admExpect(t, who+" deletes the last admin", r, http.StatusConflict, "conflict")
			if d := r.str("error_description"); d != "the last admin cannot be deleted" {
				t.Errorf("%s is told %q", who, d)
			}
		}
		if n := e.count("SELECT count(*) FROM idp_user_role r JOIN idp_user u ON u.id = r.user_id WHERE u.username = $1", name); n != 1 {
			t.Errorf("the last admin has %d roles", n)
		}
		if events := e.Publisher.Take(); len(events) != 0 {
			t.Errorf("a refused deletion published %+v", events)
		}
	}
	refused(first)
	admExpect(t, "a user without the role", e.do(http.MethodDelete, usersDoor+plain, "", agent), http.StatusNoContent)

	_, second := e.person("second-", idpcrypto.RoleAdmin)
	admExpect(t, "one of two", e.do(http.MethodDelete, usersDoor+first, "", agent), http.StatusNoContent)
	refused(second)

	// Without any admin, nobody is the last one.
	if _, err := e.Pool.Exec(context.Background(), "DELETE FROM idp_user_role"); err != nil {
		t.Fatal(err)
	}
	admExpect(t, "a user where nobody is an admin", e.do(http.MethodDelete, usersDoor+second, "", service), http.StatusNoContent)
}

// Criterion 2. The first deletion is held open at its last step; the second waits for it before it counts.
func TestTwoAdminsDeleteEachOther(t *testing.T) {
	e := admStart(t)
	ctx := context.Background()
	alice, aliceName := e.person("alice-", idpcrypto.RoleAdmin)
	bob, bobName := e.person("bob-", idpcrypto.RoleAdmin)
	byAlice, byBob := admBearer(e.cliBearer(alice)), admBearer(e.cliBearer(bob))

	hold, err := e.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Rollback(ctx)
	if _, err := hold.Exec(ctx, "SELECT 1 FROM idp_user WHERE id = $1 FOR KEY SHARE", bob); err != nil {
		t.Fatal(err)
	}
	first := e.deleting(bobName, byAlice)
	e.waitsAt("DeleteUser", first)
	second := e.deleting(aliceName, byBob)
	e.waitsAt("LockAdmins", second)
	if err := hold.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	admExpect(t, "the first", <-first, http.StatusNoContent)
	admExpect(t, "the second", <-second, http.StatusConflict, "conflict")
	if n := e.count("SELECT count(*) FROM idp_user_role WHERE role = 'qits:admin' AND user_id = $1", alice); n != 1 {
		t.Error("alice is no admin any more")
	}
}

// Criteria 3 and 4.
func TestAUsersAgentsEndWithThem(t *testing.T) {
	e := admStart(t)
	ctx := context.Background()
	alice, aliceName := e.person("alice-", idpcrypto.RoleAdmin)
	bob, _ := e.person("bob-", idpcrypto.RoleAdmin)
	agent, removed, bobs := e.adminAgentOf(alice), e.adminAgentOf(alice), e.adminAgentOf(bob)
	jwt, bobsJWT := e.introspected(agent.str("token")), e.introspected(bobs.str("token"))

	type made struct{ what, id, token string }
	mint := func(who string, by admOpt) []made {
		t.Helper()
		var out []made
		for _, m := range []struct{ what, door, body string }{
			{"an invitation", registerTokensDoor, ""},
			{"a connecting invitation", registerTokensDoor, `{"connect":true}`},
			{"a device token", deviceTokensDoor, `{"userId":"` + bob.String() + `"}`},
		} {
			r := e.do(http.MethodPost, m.door, m.body, by)
			admExpect(t, who+": "+m.what, r, http.StatusCreated)
			out = append(out, made{who + ": " + m.what, r.str("id"), r.str("token")})
		}
		return out
	}
	theirs := append(mint("the agent", admBearer(agent.str("token"))), mint("an agent that was removed", admBearer(removed.str("token")))...)
	admExpect(t, "the removal", e.do(http.MethodDelete, "/idp/api/tokens/"+removed.str("tokenId"), "", admAuth(e.workspaces())), http.StatusNoContent)
	spent := e.do(http.MethodPost, registerTokensDoor, "", admBearer(jwt))
	admExpect(t, "one more", spent, http.StatusCreated)
	if _, _, err := e.Registrations.WithToken(ctx, spent.str("token"), "carol", nil, false); err != nil {
		t.Fatalf("while alice is an admin: %v", err)
	}
	others := mint("bob's agent", admBearer(bobs.str("token")))

	admExpect(t, "delete alice", e.do(http.MethodDelete, usersDoor+aliceName, "", admBearer(bobsJWT)), http.StatusNoContent)

	admExpect(t, "the agent's token", e.do(http.MethodGet, registerTokensDoor, "", admBearer(agent.str("token"))), http.StatusUnauthorized)
	admExpect(t, "the agent's JWT", e.do(http.MethodPost, registerTokensDoor, "", admBearer(jwt)), http.StatusForbidden)
	admExpect(t, "introspection", e.do(http.MethodPost, "/idp/api/tokens/introspect", `{"token":"`+agent.str("token")+`"}`, admAuth(e.sysBasic())), http.StatusNotFound)
	list := e.do(http.MethodGet, registerTokensDoor, "", admBearer(bobs.str("token")))
	admExpect(t, "bob's agent goes on", list, http.StatusOK)
	admExpect(t, "and with its JWT", e.do(http.MethodPost, registerTokensDoor, "", admBearer(bobsJWT)), http.StatusCreated)

	state := map[any]any{}
	for _, r := range list.list() {
		state[r["id"]] = r["state"]
	}
	for _, m := range theirs {
		if state[m.id] != "REVOKED" {
			t.Errorf("%s is %v, want REVOKED", m.what, state[m.id])
		}
	}
	for _, m := range others {
		if state[m.id] != "OPEN" {
			t.Errorf("%s is %v, want OPEN", m.what, state[m.id])
		}
	}
	if state[spent.str("id")] != "USED" {
		t.Errorf("the used one is %v", state[spent.str("id")])
	}
	if _, _, err := e.Registrations.WithToken(ctx, others[0].token, "dave", nil, false); err != nil {
		t.Errorf("the invitation of bob's agent: %v", err)
	}
}

// Criterion 4: a mint that was under way when the user was deleted comes after the revocation. What it made
// is worth nothing, and holds no door open.
func TestALateMintOfADeletedUsersAgentIsWorthNothing(t *testing.T) {
	e := admStart(t)
	ctx := context.Background()
	alice, aliceName := e.person("alice-", idpcrypto.RoleAdmin)
	bob, _ := e.person("bob-", idpcrypto.RoleAdmin)
	const key = "AAAABgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAc="
	const maker = "agent:" + adminAgentID

	binds := func(token string) error {
		_, err := e.RegisterTokens.BindDevice(ctx, token, key, "phone")
		return err
	}
	door := func(want bool, when string) {
		t.Helper()
		if open, err := e.RegisterTokens.DoorOpen(ctx); err != nil || open != want {
			t.Errorf("%s: the door is open: %v, %v", when, open, err)
		}
	}
	mint := func(of uuid.UUID) (plain domain.RegisterTokenMint, connecting, device domain.ConnectingMint) {
		t.Helper()
		tokens := e.RegisterTokens.For(&of)
		var errs [3]error
		plain, errs[0] = tokens.Mint(ctx, maker, time.Hour)
		connecting, errs[1] = tokens.MintConnecting(ctx, maker, time.Hour)
		device, errs[2] = tokens.MintDevice(ctx, maker, time.Hour, bob)
		if err := errors.Join(errs[:]...); err != nil {
			t.Fatal(err)
		}
		return
	}

	admExpect(t, "delete alice", e.do(http.MethodDelete, usersDoor+aliceName, "", admAuth(e.sysBasic())), http.StatusNoContent)
	plain, connecting, device := mint(alice)
	door(false, "with the late ones alone")
	for what, token := range map[string]string{"plain": plain.Token, "connecting": connecting.Token} {
		if err := e.RegisterTokens.CheckOpen(ctx, token); err == nil {
			t.Errorf("%s: open", what)
		}
		if _, _, err := e.Registrations.WithToken(ctx, token, "back-again", nil, false); err == nil {
			t.Fatalf("%s: registered", what)
		}
	}
	for what, token := range map[string]string{"connecting": connecting.Token, "device": device.Token} {
		if err := binds(token); !errors.Is(err, domain.ErrTokenRefused) {
			t.Errorf("%s: %v, want a refusal", what, err)
		}
	}

	// The same of bob's agent is good.
	plain, connecting, device = mint(bob)
	door(true, "with those of bob's agent")
	if err := errors.Join(e.RegisterTokens.CheckOpen(ctx, plain.Token), binds(connecting.Token), binds(device.Token)); err != nil {
		t.Errorf("of bob's agent: %v", err)
	}
	if _, _, err := e.Registrations.WithToken(ctx, plain.Token, "carol", nil, false); err != nil {
		t.Errorf("of bob's agent: %v", err)
	}
}

// Criterion 5.
func TestNoTokenForAUserWhoIsGone(t *testing.T) {
	e := admStart(t)
	ctx := context.Background()
	e.person("stays-", idpcrypto.RoleAdmin)
	alice, aliceName := e.person("alice-", idpcrypto.RoleAdmin)
	ask := func(kind, contextID, userID string) admResp {
		t.Helper()
		return e.do(http.MethodPost, "/idp/api/tokens", `{"contextKind":"`+kind+`","contextId":"`+contextID+`","userId":"`+userID+`"}`, admAuth(e.workspaces()))
	}
	admExpect(t, "while alice exists", ask("workspace-admin", "a", alice.String()), http.StatusCreated)
	admExpect(t, "a fixed subject", ask("project-agent", "qits-alices", alice.String()), http.StatusCreated)
	admExpect(t, "a fixed subject of nobody", ask("project-agent", "qits-nobodys", ""), http.StatusCreated)

	// A token that is being made while the user is deleted: the deletion waits, and ends it too.
	making, err := e.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer making.Rollback(ctx)
	if _, err := making.Exec(ctx, `INSERT INTO idp_token (id, subject, token_hash, owner, context_kind, context_id, created_at, user_id)
		VALUES ($1, 'tok-late', 'late', 'o', 'workspace-admin', 'late', now(), $2)`, uuid.New(), alice); err != nil {
		t.Fatal(err)
	}
	deletion := e.deleting(aliceName, admAuth(e.sysBasic()))
	e.waitsAt("DeleteUser", deletion)
	if err := making.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	admExpect(t, "delete alice", <-deletion, http.StatusNoContent)
	if n := e.count("SELECT count(*) FROM idp_token WHERE user_id IS NOT NULL"); n != 0 {
		t.Errorf("%d tokens of alice's agents are left", n)
	}

	left := e.count("SELECT count(*) FROM idp_token")
	for name, r := range map[string]admResp{
		"deleted":                      ask("workspace-admin", "a", alice.String()),
		"never there":                  ask("workspace-admin", "a", uuid.NewString()),
		"deleted, a new fixed subject": ask("project-agent", "qits-alices", alice.String()),
		"deleted, a fixed subject":     ask("project-agent", "qits-nobodys", alice.String()),
	} {
		admExpect(t, name, r, http.StatusConflict, "conflict")
		if d := r.str("error_description"); d != "no such user" {
			t.Errorf("%s: told %q", name, d)
		}
	}
	admExpect(t, "no id", ask("workspace-admin", "a", "alice"), http.StatusBadRequest, "invalid_request")
	if n := e.count("SELECT count(*) FROM idp_token"); n != left {
		t.Errorf("%d tokens, want the %d from before", n, left)
	}
}

// Whoever commissions a fixed subject again says anew whose agent it is.
func TestAFixedSubjectTakesItsNewPerson(t *testing.T) {
	e := admStart(t)
	alice, _ := e.person("alice-", idpcrypto.RoleAdmin)
	for _, c := range []struct {
		person string
		want   int
	}{{"", 0}, {alice.String(), 1}, {"", 0}} {
		e.workspacesToken(`{"contextKind":"project-agent","contextId":"qits-fixed","userId":"` + c.person + `"}`)
		if n := e.count("SELECT count(*) FROM idp_token WHERE user_id = $1", alice); n != c.want {
			t.Errorf("commissioned for %q, %d tokens are alice's", c.person, n)
		}
	}
}

// Criterion 8, liveAdminAgent: the service that commissioned the agent still exists.
func TestAnAdminAgentEndsWithItsCommissioner(t *testing.T) {
	e := admStart(t)
	tok := e.adminAgent()
	jwt := e.introspected(tok.str("token"))
	if err := e.ServiceClients.Delete(context.Background(), e.Cfg.AgentCommissionerClientID(), ""); err != nil {
		t.Fatal(err)
	}
	for name, bearer := range map[string]string{"its token": tok.str("token"), "its JWT": jwt} {
		admExpect(t, name, e.do(http.MethodPost, registerTokensDoor, "", admBearer(bearer)), http.StatusForbidden, "access_denied")
	}
}

// Criterion 8, requireAdminAgent: the client a JWT names is of an admin agent's kind.
func TestTheRoleWithAPlainWorkspacesClientIsRefused(t *testing.T) {
	e := admStart(t)
	id, _ := e.workspacesClient("workspace", "plain")
	jwt := e.signed(id, []string{idpcrypto.RoleAdminAgent}, nil)
	admExpect(t, "mint", e.do(http.MethodPost, registerTokensDoor, "", admBearer(jwt)), http.StatusForbidden, "access_denied")
}

// Criterion 8, agentActor: an agent_id that is no id does not get into the record.
func TestALongAgentIDIsNotTheMaker(t *testing.T) {
	e := admStart(t)
	for _, length := range []int{64, 65} {
		id := strings.Repeat("a", length)
		tok := e.workspacesToken(`{"contextKind":"workspace-admin","contextId":"long","claims":{"agent_id":"` + id + `"}}`)
		inv := e.do(http.MethodPost, registerTokensDoor, "", admBearer(tok.str("token")))
		admExpect(t, "mint", inv, http.StatusCreated)
		want := "agent:" + id
		if length > 64 {
			want = "agent:" + tok.str("subject")
		}
		if n := e.count("SELECT count(*) FROM idp_register_token WHERE id = $1 AND minted_by = $2", inv.str("id"), want); n != 1 {
			t.Errorf("an agent_id of %d characters: the maker is not %s", length, want)
		}
	}
}
