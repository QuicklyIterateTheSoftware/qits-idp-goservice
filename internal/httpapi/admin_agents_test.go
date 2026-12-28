package httpapi_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
)

const adminAgentID = "0b6a3f8e-7c1d-4e2a-9f50-1a2b3c4d5e6f"

// workspaces is qits-workspaces' service client, by Basic. It alone commissions admin agents.
func (e *admEnv) workspaces() string {
	e.t.Helper()
	id := e.Cfg.AgentCommissionerClientID()
	if id != "dev-qits-workspaces-goservice" {
		e.t.Fatalf("qits-workspaces is %q", id)
	}
	if e.agentsSecret == "" {
		e.agentsSecret = e.createServiceClient(id)
	}
	return admBasic(id, e.agentsSecret)
}

func (e *admEnv) workspacesToken(body string) admResp {
	e.t.Helper()
	r := e.do(http.MethodPost, "/idp/api/tokens", body, admAuth(e.workspaces()))
	admExpect(e.t, "commission a token", r, http.StatusCreated)
	return r
}

func (e *admEnv) workspacesClient(kind, contextID string) (string, string) {
	e.t.Helper()
	r := e.commissionClient(e.workspaces(), `{"contextKind":"`+kind+`","contextId":"`+contextID+`"}`)
	admExpect(e.t, "commission a client", r, http.StatusCreated)
	return r.str("clientId"), r.str("secret")
}

// adminAgent commissions the token of an admin agent, as qits-workspaces does.
func (e *admEnv) adminAgent() admResp {
	e.t.Helper()
	return e.workspacesToken(`{"contextKind":"workspace-admin","contextId":"agent-` + adminAgentID +
		`","claims":{"project":"p-1","agent":"` + adminAgentID + `","agent_id":"` + adminAgentID + `"}}`)
}

// introspected is the JWT that services get for a commissioned token.
func (e *admEnv) introspected(token string) string {
	e.t.Helper()
	r := e.do(http.MethodPost, "/idp/api/tokens/introspect", `{"token":"`+token+`"}`, admAuth(e.sysBasic()))
	admExpect(e.t, "introspect", r, http.StatusOK)
	return r.str("accessToken")
}

// adminAgentCredentials are the forms in which an admin agent comes, each with the maker it leaves.
func (e *admEnv) adminAgentCredentials() map[string]struct{ bearer, actor string } {
	e.t.Helper()
	tok := e.adminAgent()
	leader, _ := e.person("leader-", idpcrypto.RoleAdmin)
	led := e.adminAgentOf(leader)
	nameless := e.workspacesToken(`{"contextKind":"workspace-admin","contextId":"nameless"}`)
	clientID, secret := e.workspacesClient("workspace-admin", "client")
	return map[string]struct{ bearer, actor string }{
		"its token":                {tok.str("token"), "agent:" + adminAgentID},
		"the JWT of its token":     {e.introspected(tok.str("token")), "agent:" + adminAgentID},
		"a token of a person's":    {led.str("token"), "agent:" + adminAgentID},
		"the JWT of a person's":    {e.introspected(led.str("token")), "agent:" + adminAgentID},
		"a token without agent_id": {nameless.str("token"), "agent:" + nameless.str("subject")},
		"the JWT of its client":    {e.mustClientToken(clientID, secret), "agent:" + clientID},
	}
}

func TestAdminAgentsMayWhatAdminsMay(t *testing.T) {
	e := admStart(t)
	admin, _ := e.person("admin-", idpcrypto.RoleAdmin)
	bob, _ := e.person("bob-")
	adminBy := admBearer(e.cliBearer(admin))
	for name, c := range e.adminAgentCredentials() {
		by := admBearer(c.bearer)
		row := func(id string) map[string]any {
			t.Helper()
			list := e.do(http.MethodGet, registerTokensDoor, "", by)
			admExpect(t, name+": the list", list, http.StatusOK)
			for _, r := range list.list() {
				if r["id"] == id {
					return r
				}
			}
			t.Fatalf("%s: %s is not in the list", name, id)
			return nil
		}

		for _, body := range []string{"", `{"connect":true,"ttl":"1h"}`} {
			inv := e.do(http.MethodPost, registerTokensDoor, body, by)
			admExpect(t, name+": an invitation", inv, http.StatusCreated)
			path := registerTokensDoor + "/" + inv.str("id")
			admExpect(t, name+": reads it", e.do(http.MethodGet, path, "", by), http.StatusOK)
			if r := row(inv.str("id")); r["mintedBy"] != c.actor || r["mintedByName"] != c.actor {
				t.Errorf("%s: made by %v (%v), want %s", name, r["mintedBy"], r["mintedByName"], c.actor)
			}
			admExpect(t, name+": revokes it", e.do(http.MethodDelete, path, "", by), http.StatusNoContent)
			if r := row(inv.str("id")); r["revokedBy"] != c.actor || r["state"] != "REVOKED" {
				t.Errorf("%s: %v by %v, want REVOKED by %s", name, r["state"], r["revokedBy"], c.actor)
			}
		}
		admExpect(t, name+": over 7 days", e.do(http.MethodPost, registerTokensDoor, `{"ttl":"169h"}`, by), http.StatusBadRequest, "invalid_request")

		device := e.do(http.MethodPost, deviceTokensDoor, `{"userId":"`+bob.String()+`"}`, by)
		admExpect(t, name+": a device token", device, http.StatusCreated)
		if r := row(device.str("id")); r["mintedBy"] != c.actor || r["userId"] != bob.String() {
			t.Errorf("%s: a device token for %v by %v", name, r["userId"], r["mintedBy"])
		}
		admExpect(t, name+": a device token for itself", e.do(http.MethodPost, deviceTokensDoor, "", by), http.StatusBadRequest, "invalid_request")
		admExpect(t, name+": for nobody", e.do(http.MethodPost, deviceTokensDoor, `{"userId":"`+uuid.NewString()+`"}`, by), http.StatusNotFound, "not_found")

		_, victim := e.person("victim-")
		admExpect(t, name+": the users", e.do(http.MethodGet, "/idp/api/users", "", by), http.StatusOK)
		admExpect(t, name+": the subjects", e.do(http.MethodGet, "/idp/api/user-subjects", "", by), http.StatusOK)
		admExpect(t, name+": deletes a user", e.do(http.MethodDelete, "/idp/api/users/"+victim, "", by), http.StatusNoContent)
	}
	admExpect(t, "a person sees them too", e.do(http.MethodGet, registerTokensDoor, "", adminBy), http.StatusOK)
}

// An invitation of an admin agent registers a person, also when the agent has ended meanwhile.
func TestAnAdminAgentsInvitationRegisters(t *testing.T) {
	e := admStart(t)
	leader, _ := e.person("leader-", idpcrypto.RoleAdmin)
	for name, tok := range map[string]admResp{"erin": e.adminAgent(), "frank": e.adminAgentOf(leader)} {
		inv := e.do(http.MethodPost, registerTokensDoor, "", admBearer(tok.str("token")))
		admExpect(t, "mint", inv, http.StatusCreated)
		admExpect(t, "the agent ends", e.do(http.MethodDelete, "/idp/api/tokens/"+tok.str("tokenId"), "", admAuth(e.workspaces())), http.StatusNoContent)
		reg, _, err := e.Registrations.WithToken(context.Background(), inv.str("token"), name, nil, false)
		if err != nil || !reg.Account.HasRole(idpcrypto.RoleAdmin) {
			t.Fatalf("register %s: %v, roles %v", name, err, reg.Account.Roles)
		}
	}
}

// The role counts only while the idp still has the agent's credential.
func TestAnAdminAgentThatEndedIsRefused(t *testing.T) {
	e := admStart(t)
	ctx := context.Background()
	tok := e.adminAgent()
	deleted := e.introspected(tok.str("token"))
	admExpect(t, "delete", e.do(http.MethodDelete, "/idp/api/tokens/"+tok.str("tokenId"), "", admAuth(e.workspaces())), http.StatusNoContent)

	expired := e.adminAgent()
	expiredJWT := e.introspected(expired.str("token"))
	if _, err := e.Pool.Exec(ctx, "UPDATE idp_token SET expires_at = now() - interval '1 second' WHERE id = $1", expired.str("tokenId")); err != nil {
		t.Fatal(err)
	}
	orphan := e.adminAgent()
	orphanJWT := e.introspected(orphan.str("token"))
	if _, err := e.Pool.Exec(ctx, "UPDATE idp_token SET owner = 'dev-gone' WHERE id = $1", orphan.str("tokenId")); err != nil {
		t.Fatal(err)
	}
	clientID, secret := e.workspacesClient("workspace-admin", "ended")
	client := e.mustClientToken(clientID, secret)
	admExpect(t, "decommission", e.do(http.MethodDelete, "/idp/api/clients/"+clientID, "", admAuth(e.workspaces())), http.StatusNoContent)

	admin := []string{idpcrypto.RoleAdminAgent}
	workspace := e.workspacesToken(`{"contextKind":"workspace","contextId":"plain"}`)
	for name, c := range map[string]struct {
		bearer string
		want   int
	}{
		"the JWT of a deleted token":               {deleted, http.StatusForbidden},
		"a deleted token":                          {tok.str("token"), http.StatusUnauthorized},
		"the JWT of an expired token":              {expiredJWT, http.StatusForbidden},
		"an expired token":                         {expired.str("token"), http.StatusUnauthorized},
		"the JWT of a token whose owner is gone":   {orphanJWT, http.StatusForbidden},
		"a token whose owner is gone":              {orphan.str("token"), http.StatusForbidden},
		"the JWT of a decommissioned client":       {client, http.StatusForbidden},
		"the role with the subject of nobody":      {e.signed("a", admin, nil), http.StatusForbidden},
		"the role with a plain workspace's token":  {e.signed(workspace.str("subject"), admin, nil), http.StatusForbidden},
		"the role with a person's subject":         {e.signed(uuid.NewString(), admin, nil), http.StatusForbidden},
		"the role with a service client's subject": {e.signed(e.sysID, admin, nil), http.StatusForbidden},
	} {
		for _, d := range adminAgentDoors() {
			admExpect(t, name+" on "+d.name, e.do(d.method, d.path, d.body, admBearer(c.bearer)), c.want)
		}
	}
}

type adminAgentDoor struct{ name, method, path, body string }

func adminAgentDoors() []adminAgentDoor {
	out := []adminAgentDoor{
		{"read a register token", http.MethodGet, registerTokensDoor + "/" + uuid.NewString(), ""},
		{"mint a device token", http.MethodPost, deviceTokensDoor, `{"userId":"` + uuid.NewString() + `"}`},
	}
	for _, d := range admDoors() {
		out = append(out, adminAgentDoor{d.name, d.method, d.path, ""})
	}
	return out
}

// Nobody else came in with the admin agents.
func TestTheDeskServicesAndOtherAgentsStayOut(t *testing.T) {
	e := admStart(t)
	refused := map[string]admOpt{}
	for _, kind := range []string{"desk-delivery", "desk-session", "workspace", "named-agent", "agent-container", "refinement", "ci-run", "target-runner"} {
		tok := e.workspacesToken(`{"contextKind":"` + kind + `","contextId":"c-1"}`).str("token")
		id, secret := e.workspacesClient(kind, "c-2")
		refused[kind+" token"] = admBearer(tok)
		refused[kind+" JWT"] = admBearer(e.introspected(tok))
		refused[kind+" client's JWT"] = admBearer(e.mustClientToken(id, secret))
		refused[kind+" client by Basic"] = admAuth(admBasic(id, secret))
	}
	refused["project-agent token"] = admBearer(e.workspacesToken(`{"contextKind":"project-agent","contextId":"qits-abc-agent"}`).str("token"))
	service := e.createServiceClient("dev-qits-landing")
	refused["a service's bearer"] = admBearer(e.mustClientToken("dev-qits-landing", service))
	// A person has no Basic either.
	id, secret := e.workspacesClient("workspace-admin", "by-basic")
	refused["an admin agent's client by Basic"] = admAuth(admBasic(id, secret))
	// Another service client is no admin by an admin agent that it commissioned before qits-5597.
	own, err := e.CommissionedTokens.Commission(t.Context(), e.sysID, "workspace-admin", "self", nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	client, err := e.DynamicClients.Commission(t.Context(), e.sysID, "workspace-admin", "self", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	refused["an admin agent of another service"] = admBearer(own.Token)
	refused["its JWT"] = admBearer(e.introspected(own.Token))
	refused["the JWT of such a client"] = admBearer(e.mustClientToken(client.ClientID, client.Secret))
	for name, by := range refused {
		for _, d := range adminAgentDoors() {
			admExpect(t, name+" on "+d.name, e.do(d.method, d.path, d.body, by), http.StatusForbidden, "access_denied")
		}
	}
}

// What is a person's own stays theirs, and no agent manages service clients.
func TestAdminAgentsStayOutOfWhatIsAPersonsOwn(t *testing.T) {
	e := admStart(t)
	id := uuid.NewString()
	doors := []adminAgentDoor{
		{"set a password", http.MethodPost, "/idp/api/auth/password", `{"password":"long-enough-password"}`},
		{"passkeys", http.MethodGet, "/idp/api/passkeys", ""},
		{"delete a passkey", http.MethodDelete, "/idp/api/passkeys/x", ""},
		{"remembered browsers", http.MethodGet, "/idp/api/remembered-devices", ""},
		{"forget a browser", http.MethodDelete, "/idp/api/remembered-devices/" + id, ""},
		{"devices", http.MethodGet, "/idp/api/devices", ""},
		{"revoke a device", http.MethodDelete, "/idp/api/devices/" + id, ""},
		{"workstations", http.MethodGet, "/idp/api/workstations", ""},
		{"own device tokens", http.MethodGet, deviceTokensDoor, ""},
		{"revoke an own device token", http.MethodDelete, deviceTokensDoor + "/" + id, ""},
		{"commission a token", http.MethodPost, "/idp/api/tokens", `{"contextKind":"workspace-admin","contextId":"x"}`},
		{"commission a client", http.MethodPost, "/idp/api/clients", `{"contextKind":"workspace-admin","contextId":"x"}`},
		{"create a service client", http.MethodPost, "/idp/api/service-clients", `{"clientId":"dev-x"}`},
		{"rotate a service client", http.MethodPost, "/idp/api/service-clients/" + e.sysID + "/secret", ""},
	}
	for name, c := range e.adminAgentCredentials() {
		for _, d := range doors {
			if r := e.do(d.method, d.path, d.body, admBearer(c.bearer)); r.status != http.StatusUnauthorized && r.status != http.StatusForbidden {
				t.Errorf("%s on %s: %d %s", name, d.name, r.status, r.raw)
			}
		}
	}

	// As for a person, a token that a service exchanged the agent's for makes no device token.
	claims := admClaims(t, e.introspected(e.adminAgent().str("token")))
	exchanged := e.signed(claims["sub"].(string), []string{idpcrypto.RoleAdminAgent}, jwt.MapClaims{"act": map[string]string{"sub": "dev-qits-egress"}})
	admExpect(t, "exchanged, a device token", e.do(http.MethodPost, deviceTokensDoor, `{"userId":"`+id+`"}`, admBearer(exchanged)), http.StatusForbidden)
	admExpect(t, "exchanged, an invitation", e.do(http.MethodPost, registerTokensDoor, "", admBearer(exchanged)), http.StatusCreated)
}

// The secret is in the one answer, and in no log.
func TestAnAdminAgentsTokensAreNotLogged(t *testing.T) {
	e, log := failedReadStart(t)
	bob, _ := e.person("bob-")
	agent := e.adminAgent().str("token")
	log.take()
	inv := e.do(http.MethodPost, registerTokensDoor, "", admBearer(agent))
	admExpect(t, "mint", inv, http.StatusCreated)
	device := e.do(http.MethodPost, deviceTokensDoor, `{"userId":"`+bob.String()+`"}`, admBearer(agent))
	admExpect(t, "device", device, http.StatusCreated)
	list := e.do(http.MethodGet, registerTokensDoor, "", admBearer(agent))
	out := log.take()
	for _, secret := range []string{inv.str("token"), device.str("token"), agent} {
		if secret == "" || strings.Contains(out, secret) || strings.Contains(string(list.raw), secret) {
			t.Errorf("a secret is missing, logged or listed")
		}
	}
}
