package httpapi_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
)

// IdpServiceClientsControllerTest: the Basic writes.
func TestAdmServiceClientWrites(t *testing.T) {
	e := admStart(t)
	ctx := context.Background()
	create := func(body string, opts ...admOpt) admResp {
		if len(opts) == 0 {
			opts = []admOpt{admAuth(e.sysBasic())}
		}
		return e.do(http.MethodPost, "/idp/api/service-clients", body, opts...)
	}

	// createAnswersOnceAndTheRowHoldsOnlyAHash
	r := create(`{"clientId":"svc-a"}`)
	admExpect(t, "create", r, http.StatusCreated)
	if r.header.Get("Cache-Control") != "no-store" || r.str("clientId") != "svc-a" || r.str("createdBy") != e.sysID || r.str("createdAt") == "" {
		t.Fatalf("create answer = %s (Cache-Control %q)", r.raw, r.header.Get("Cache-Control"))
	}
	secret := r.str("secret")
	var hash string
	if err := e.Pool.QueryRow(ctx, "SELECT secret_hash FROM idp_service_client WHERE client_id = 'svc-a'").Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(hash, secret) || !strings.HasPrefix(hash, "sha-256:") {
		t.Errorf("row holds %q", hash)
	}
	// aDatabaseOnlyTokenCarriesTheCodeShapeExactly
	claims := admClaims(t, e.mustClientToken("svc-a", secret))
	if g := admStrings(claims["groups"]); claims["sub"] != "svc-a" || claims["project"] != "*" || len(g) != 2 || g[0] != idpcrypto.RoleSystem || g[1] != "clients/svc-a" {
		t.Errorf("service token claims = %v", claims)
	}

	// createTwiceIsAConflict
	admExpect(t, "create twice", create(`{"clientId":"svc-a"}`), http.StatusConflict, "conflict")

	// badIdsAreRefused
	for _, body := range []string{`{"clientId":"Upper"}`, `{"clientId":"dyn-x"}`, `{"clientId":"1abc"}`, `{"clientId":"qits-cli"}`, `{"clientId":""}`, `{}`, `{`, ``} {
		admExpect(t, "bad id "+body, create(body), http.StatusBadRequest, "invalid_request")
	}

	// aDatabaseOnlyServiceClientMayCommissionAndReplaceGitRefs
	com := e.commissionClient(admBasic("svc-a", secret), `{"contextKind":"workspace","contextId":"db-only"}`)
	admExpect(t, "db-only client commissions", com, http.StatusCreated)
	if com.str("owner") != "svc-a" {
		t.Errorf("owner = %q", com.str("owner"))
	}
	admExpect(t, "db-only client replaces refs", e.do(http.MethodPut, "/idp/api/clients/"+com.str("clientId")+"/git-refs", `{"gitRefs":["refs/heads/epic/e-2"]}`, admAuth(admBasic("svc-a", secret))), http.StatusOK)

	// rotateKeepsThePreviousSecretLiveAndAnswersOnce, rotatingAnUnknownIdIs404
	rot := e.do(http.MethodPost, "/idp/api/service-clients/svc-a/secret", "", admAuth(e.sysBasic()))
	admExpect(t, "rotate", rot, http.StatusOK)
	if rot.header.Get("Cache-Control") != "no-store" || rot.str("clientId") != "svc-a" || rot.str("secret") == secret || rot.str("rotatedAt") == "" {
		t.Errorf("rotate answer = %s", rot.raw)
	}
	e.mustClientToken("svc-a", rot.str("secret"))
	e.mustClientToken("svc-a", secret)
	admExpect(t, "rotate unknown", e.do(http.MethodPost, "/idp/api/service-clients/svc-never-created/secret", "", admAuth(e.sysBasic())), http.StatusNotFound, "not_found")
	if got := e.do(http.MethodGet, "/idp/api/service-clients/svc-a", "", admAuth(e.sysBasic())); got.str("rotatedAt") == "" {
		t.Errorf("get after rotate lacks rotatedAt: %s", got.raw)
	}

	// aServiceClientMayNotDeleteItsOwnRow, deleteRemovesTheRowAnd404sTwice
	bSecret := create(`{"clientId":"svc-b"}`).str("secret")
	admExpect(t, "self delete", e.do(http.MethodDelete, "/idp/api/service-clients/svc-b", "", admAuth(admBasic("svc-b", bSecret))), http.StatusConflict, "conflict")
	admExpect(t, "still there", e.do(http.MethodGet, "/idp/api/service-clients/svc-b", "", admAuth(e.sysBasic())), http.StatusOK)
	admExpect(t, "delete other", e.do(http.MethodDelete, "/idp/api/service-clients/svc-a", "", admAuth(admBasic("svc-b", bSecret))), http.StatusNoContent)
	admExpect(t, "delete twice", e.do(http.MethodDelete, "/idp/api/service-clients/svc-a", "", admAuth(admBasic("svc-b", bSecret))), http.StatusNotFound, "not_found")
	admExpect(t, "get deleted", e.do(http.MethodGet, "/idp/api/service-clients/svc-a", "", admAuth(e.sysBasic())), http.StatusNotFound, "not_found")

	// aCommissionedCallerIsRefused, everyVerbNeedsCredentials
	dynID, dynSecret := e.mustCommissionClient("svc-mgmt-refusal", "ctx")
	admExpect(t, "commissioned creates", create(`{"clientId":"svc-c"}`, admAuth(admBasic(dynID, dynSecret))), http.StatusForbidden, "access_denied")
	admExpect(t, "commissioned lists", e.do(http.MethodGet, "/idp/api/service-clients", "", admAuth(admBasic(dynID, dynSecret))), http.StatusForbidden, "access_denied")
	admExpect(t, "commissioned rotates", e.do(http.MethodPost, "/idp/api/service-clients/svc-b/secret", "", admAuth(admBasic(dynID, dynSecret))), http.StatusForbidden)
	admExpect(t, "commissioned deletes", e.do(http.MethodDelete, "/idp/api/service-clients/svc-b", "", admAuth(admBasic(dynID, dynSecret))), http.StatusForbidden)
	admExpect(t, "nobody lists", e.do(http.MethodGet, "/idp/api/service-clients", ""), http.StatusUnauthorized)
	admExpect(t, "wrong caller creates", create(`{"clientId":"svc-anon"}`, admAuth(admBasic("wrong-caller", "wrong"))), http.StatusUnauthorized, "invalid_client")
	admExpect(t, "nobody rotates", e.do(http.MethodPost, "/idp/api/service-clients/svc-b/secret", ""), http.StatusUnauthorized)
	admExpect(t, "nobody deletes", e.do(http.MethodDelete, "/idp/api/service-clients/svc-b", ""), http.StatusUnauthorized)

	// anAgentBearerIsRefusedOnEveryWrite, anAdminWorkspaceBearerIsStillRefusedOnEveryWrite,
	// anAgentsOpaqueTokenReadsAndWritesNothing
	for name, bearer := range map[string]string{
		"agent bearer":           e.signed("a", []string{idpcrypto.RoleAgent}, nil),
		"admin-agent bearer":     e.signed("a", []string{idpcrypto.RoleAdminAgent}, nil),
		"workspace opaque token": e.mustCommissionToken(`{"contextKind":"workspace","contextId":"o"}`).str("token"),
	} {
		admExpect(t, name+" creates", create(`{"clientId":"svc-bearer-created"}`, admBearer(bearer)), http.StatusUnauthorized)
		admExpect(t, name+" rotates", e.do(http.MethodPost, "/idp/api/service-clients/svc-b/secret", "", admBearer(bearer)), http.StatusUnauthorized)
		admExpect(t, name+" deletes", e.do(http.MethodDelete, "/idp/api/service-clients/svc-b", "", admBearer(bearer)), http.StatusUnauthorized)
	}
	admExpect(t, "nothing created by a bearer", e.do(http.MethodGet, "/idp/api/service-clients/svc-bearer-created", "", admAuth(e.sysBasic())), http.StatusNotFound)
	if got := e.do(http.MethodGet, "/idp/api/service-clients/svc-b", "", admAuth(e.sysBasic())); got.obj()["rotatedAt"] != nil {
		t.Errorf("a refused rotate moved the row: %s", got.raw)
	}
	e.mustClientToken("svc-b", bSecret)
}

// IdpServiceClientsControllerTest: the reads (Basic, bearer, opaque token, session).
func TestAdmServiceClientReads(t *testing.T) {
	e := admStart(t)
	e.createServiceClient("svc-read")
	admin, _ := e.person("admin-", idpcrypto.RoleAdmin)
	plain, _ := e.person("plain-")
	waID, waSecret := e.mustCommissionClient("workspace-admin", "wa")
	deskID, deskSecret := e.mustCommissionClient("desk-delivery", "desk")

	readers := map[string]admOpt{
		"system basic":           admAuth(e.sysBasic()),
		"agent bearer":           admBearer(e.signed("a", []string{idpcrypto.RoleAgent}, nil)),
		"system bearer":          admBearer(e.mustClientToken(e.sysID, e.sysSecret)),
		"admin bearer":           admBearer(e.signed(admin.String(), []string{idpcrypto.RoleAdmin}, nil)),
		"admin-agent bearer":     admBearer(e.signed("a", []string{idpcrypto.RoleAdminAgent}, nil)),
		"workspace-admin jwt":    admBearer(e.mustClientToken(waID, waSecret)),
		"desk-admin bearer":      admBearer(e.signed("d", []string{idpcrypto.RoleDeskAdmin}, nil)),
		"desk-delivery jwt":      admBearer(e.mustClientToken(deskID, deskSecret)),
		"workspace opaque token": admBearer(e.mustCommissionToken(`{"contextKind":"workspace","contextId":"r"}`).str("token")),
		"desk opaque token":      admBearer(e.mustCommissionToken(`{"contextKind":"desk-delivery","contextId":"r"}`).str("token")),
		"admin session":          admSession(e.sessionOf(admin)),
	}
	for name, opt := range readers {
		one := e.do(http.MethodGet, "/idp/api/service-clients/svc-read", "", opt)
		admExpect(t, name+" gets", one, http.StatusOK)
		if one.str("clientId") != "svc-read" || one.str("source") != "database" || one.str("createdAt") == "" {
			t.Errorf("%s: get = %s", name, one.raw)
		}
		if _, leaked := one.obj()["secret"]; leaked {
			t.Errorf("%s: get leaks a secret", name)
		}
		all := e.do(http.MethodGet, "/idp/api/service-clients", "", opt)
		admExpect(t, name+" lists", all, http.StatusOK)
		seen := false
		for _, row := range all.list() {
			if row["source"] != "database" {
				t.Errorf("%s: row with source %v", name, row["source"])
			}
			if _, leaked := row["secret"]; leaked {
				t.Errorf("%s: listing leaks a secret", name)
			}
			seen = seen || row["clientId"] == "svc-read"
		}
		if !seen {
			t.Errorf("%s: listing misses svc-read: %s", name, all.raw)
		}
	}
	// getAndListReportTheSourceOfEachId
	admExpect(t, "unknown id", e.do(http.MethodGet, "/idp/api/service-clients/svc-does-not-exist", "", admAuth(e.sysBasic())), http.StatusNotFound, "not_found")

	// aBearerWithoutAReadRoleIsForbidden, aBearerThatDoesNotVerifyIsUnauthenticated,
	// aSessionWithoutAdminIsForbiddenAndNoSessionIs401WithoutAChallenge
	ciID, ciSecret := e.mustCommissionClient("ci-run", "ci")
	good := e.signed("a", []string{idpcrypto.RoleAgent}, nil)
	// Same header and claims, someone else's signature: one signature character flipped.
	mid := len(good) - 20
	flip := map[bool]string{true: "A", false: "B"}[good[mid] != 'A']
	tampered := good[:mid] + flip + good[mid+1:]
	deleted := e.mustCommissionToken(`{"contextKind":"workspace","contextId":"gone"}`)
	admExpect(t, "delete token", e.do(http.MethodDelete, "/idp/api/tokens/"+deleted.str("tokenId"), "", admAuth(e.sysBasic())), http.StatusNoContent)
	refused := []struct {
		name string
		opt  admOpt
		want int
		code string
	}{
		{"ci-run jwt", admBearer(e.mustClientToken(ciID, ciSecret)), http.StatusForbidden, "access_denied"},
		{"ci-run opaque", admBearer(e.mustCommissionToken(`{"contextKind":"ci-run","contextId":"r"}`).str("token")), http.StatusForbidden, "access_denied"},
		{"tampered jwt", admBearer(tampered), http.StatusUnauthorized, "invalid_token"},
		{"deleted opaque", admBearer(deleted.str("token")), http.StatusUnauthorized, "invalid_token"},
		{"non-admin session", admSession(e.sessionOf(plain)), http.StatusForbidden, "access_denied"},
		{"no credentials", nil, http.StatusUnauthorized, "invalid_credentials"},
		{"unsupported scheme", admAuth("Negotiate abc"), http.StatusUnauthorized, "invalid_client"},
		{"wrong basic", admAuth(admBasic(e.sysID, "nope")), http.StatusUnauthorized, "invalid_client"},
	}
	for _, c := range refused {
		var opts []admOpt
		if c.opt != nil {
			opts = append(opts, c.opt)
		}
		for _, path := range []string{"/idp/api/service-clients", "/idp/api/service-clients/svc-read"} {
			r := e.do(http.MethodGet, path, "", opts...)
			admExpect(t, c.name+" on "+path, r, c.want, c.code)
			if c.name == "no credentials" && r.header.Get("WWW-Authenticate") != "" {
				t.Errorf("no session got a challenge %q", r.header.Get("WWW-Authenticate"))
			}
		}
	}
	// An admin session reads but never writes.
	admExpect(t, "admin session creates", e.do(http.MethodPost, "/idp/api/service-clients", `{"clientId":"svc-session"}`, admSession(e.sessionOf(admin))), http.StatusUnauthorized)
}

// POST /idp/api/gc/service-clients (UnclaimedServiceClientCollector door).
func TestAdmCollectUnclaimedServiceClients(t *testing.T) {
	e := admStart(t)
	ctx := context.Background()
	e.createServiceClient("svc-claimed")
	e.createServiceClient("svc-unclaimed")
	e.createServiceClient("svc-young")
	old := time.Now().Add(-7 * time.Hour)
	if _, err := e.Pool.Exec(ctx, "UPDATE idp_service_client SET created_at = $1 WHERE client_id <> 'svc-young'", old); err != nil {
		t.Fatal(err)
	}
	const door = "/idp/api/gc/service-clients"
	body := `{"dryRun":true,"claims":[{"clientId":"svc-claimed"},{"clientId":"  "}]}`

	verdicts := func(r admResp) map[string]string {
		out := map[string]string{}
		for _, key := range []string{"removed", "kept"} {
			l, _ := r.obj()[key].([]any)
			for _, v := range l {
				m := v.(map[string]any)
				out[m["clientId"].(string)] = m["reason"].(string)
			}
		}
		return out
	}

	dry := e.do(http.MethodPost, door, body, admAuth(e.sysBasic()))
	admExpect(t, "dry run", dry, http.StatusOK)
	want := map[string]string{"svc-claimed": "claimed", "svc-unclaimed": "unclaimed", "svc-young": "grace", e.sysID: "caller"}
	got := verdicts(dry)
	for id, reason := range want {
		if got[id] != reason {
			t.Errorf("dry run verdict for %s = %q, want %q (%s)", id, got[id], reason, dry.raw)
		}
	}
	if dry.obj()["dryRun"] != true {
		t.Errorf("dryRun not echoed: %s", dry.raw)
	}
	if !e.ServiceClients.Exists(ctx, "svc-unclaimed") {
		t.Fatal("a dry run removed a client")
	}

	// A live service client's own bearer collects for real.
	bearer := e.mustClientToken(e.sysID, e.sysSecret)
	wet := e.do(http.MethodPost, door, `{"claims":[{"clientId":"svc-claimed"}]}`, admBearer(bearer))
	admExpect(t, "collect by bearer", wet, http.StatusOK)
	if verdicts(wet)[e.sysID] != "caller" {
		t.Errorf("the bearer's own client must be kept as caller: %s", wet.raw)
	}
	if e.ServiceClients.Exists(ctx, "svc-unclaimed") {
		t.Error("svc-unclaimed survived a real collection")
	}

	// Refusals.
	wsID, wsSecret := e.mustCommissionClient("workspace", "gc")
	goneSecret := e.createServiceClient("svc-gone")
	goneBearer := e.mustClientToken("svc-gone", goneSecret)
	if err := e.ServiceClients.Delete(ctx, "svc-gone", ""); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		body string
		opt  admOpt
		want int
		code string
	}{
		{"empty claims", `{"claims":[]}`, admAuth(e.sysBasic()), http.StatusBadRequest, "invalid_request"},
		{"only blank claims", `{"claims":[{"clientId":" "}]}`, admAuth(e.sysBasic()), http.StatusBadRequest, "invalid_request"},
		{"malformed", `{`, admAuth(e.sysBasic()), http.StatusBadRequest, "invalid_request"},
		{"opaque token", body, admBearer(e.mustCommissionToken(`{"contextKind":"workspace","contextId":"gc"}`).str("token")), http.StatusForbidden, "access_denied"},
		{"not a jwt", body, admAuth("Bearer garbage"), http.StatusUnauthorized, "invalid_token"},
		{"commissioned jwt", body, admBearer(e.mustClientToken(wsID, wsSecret)), http.StatusForbidden, "access_denied"},
		{"system groups on a dyn- sub", body, admBearer(e.signed("dyn-x", []string{idpcrypto.RoleSystem}, nil)), http.StatusForbidden, "access_denied"},
		{"a deleted client's bearer", body, admBearer(goneBearer), http.StatusForbidden, "access_denied"},
		{"commissioned basic", body, admAuth(admBasic(wsID, wsSecret)), http.StatusForbidden, "access_denied"},
		{"no credentials", body, nil, http.StatusUnauthorized, "invalid_client"},
	} {
		var opts []admOpt
		if c.opt != nil {
			opts = append(opts, c.opt)
		}
		admExpect(t, c.name, e.do(http.MethodPost, door, c.body, opts...), c.want, c.code)
	}
}
