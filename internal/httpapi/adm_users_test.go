package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
)

// admDoor is one of the three admin doors (UserAdministrationTest.doors).
type admDoor struct {
	name   string
	method string
	path   string
}

func admDoors() []admDoor {
	return []admDoor{
		{"mint register token", http.MethodPost, "/idp/api/register-tokens"},
		{"list register tokens", http.MethodGet, "/idp/api/register-tokens"},
		{"revoke a register token", http.MethodDelete, "/idp/api/register-tokens/" + uuid.NewString()},
		{"list users", http.MethodGet, "/idp/api/users"},
		{"delete user", http.MethodDelete, "/idp/api/users/nobody-" + uuid.NewString()},
	}
}

// UserAdministrationTest#anAdminSessionMintsARegisterTokenThatInvitesTheNextPerson,
// #anAdminPersonsBearerMintsARegisterToken, #theSystemClientOverBasicStillMints.
func TestAdmRegisterTokenMintedByEachAdminCaller(t *testing.T) {
	e := admStart(t)
	ctx := context.Background()
	admin, _ := e.person("admin-", idpcrypto.RoleAdmin)

	mintedBy := func(id string) string {
		t.Helper()
		var by string
		if err := e.Pool.QueryRow(ctx, "SELECT minted_by FROM idp_register_token WHERE id = $1", id).Scan(&by); err != nil {
			t.Fatalf("read minted_by: %v", err)
		}
		return by
	}

	r := e.do(http.MethodPost, "/idp/api/register-tokens", "", admSession(e.sessionOf(admin)))
	admExpect(t, "mint by admin session", r, http.StatusCreated)
	if cc := r.header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	if tok := r.str("token"); len(tok) != 43 {
		t.Errorf("token length = %d, want 43 (256-bit base64url)", len(tok))
	}
	if r.str("createdAt") == "" {
		t.Errorf("createdAt missing: %s", r.raw)
	}
	if got := mintedBy(r.str("id")); got != "user:"+admin.String() {
		t.Errorf("minted_by = %q, want user:%s", got, admin)
	}
	// It is an invite: the next person registers with it.
	if _, _, err := e.Registrations.WithToken(ctx, r.str("token"), "invited-"+admin.String()[:8], nil, false); err != nil {
		t.Fatalf("register with the minted token: %v", err)
	}

	r = e.do(http.MethodPost, "/idp/api/register-tokens", "", admBearer(e.cliBearer(admin)))
	admExpect(t, "mint by admin bearer", r, http.StatusCreated)
	if got := mintedBy(r.str("id")); got != "user:"+admin.String() {
		t.Errorf("bearer minted_by = %q", got)
	}

	r = e.do(http.MethodPost, "/idp/api/register-tokens", "", admAuth(e.sysBasic()))
	admExpect(t, "mint by system basic", r, http.StatusCreated)
	if got := mintedBy(r.str("id")); got != e.sysID {
		t.Errorf("basic minted_by = %q, want %s", got, e.sysID)
	}
	// The read door admits the same callers.
	admExpect(t, "read by system basic", e.do(http.MethodGet, "/idp/api/register-tokens/"+r.str("id"), "", admAuth(e.sysBasic())), http.StatusOK)
}

// UserAdministrationTest#everyBearerButAnAdminPersonsIsRefused,
// #aCommissionedBasicClientIsStillRefused, #noCredentialsIs401WithoutAChallengeAndANonAdminSessionIs403.
func TestAdmAdminDoorsRefuseEveryoneElse(t *testing.T) {
	e := admStart(t)
	agentID, agentSecret := e.mustCommissionClient("workspace", "admin-"+uuid.NewString())
	plain, _ := e.person("plain-")
	demoted, _ := e.person("demoted-", idpcrypto.RoleAdmin)
	demotedBearer := e.cliBearer(demoted)
	if _, err := e.Pool.Exec(context.Background(), "DELETE FROM idp_user_role WHERE user_id = $1", demoted); err != nil {
		t.Fatalf("demote: %v", err)
	}

	forbidden := map[string]string{
		"system bearer":                        "Bearer " + e.mustClientToken(e.sysID, e.sysSecret),
		"agent bearer":                         "Bearer " + e.mustClientToken(agentID, agentSecret),
		"plain person bearer":                  "Bearer " + e.cliBearer(plain),
		"demoted admin bearer":                 "Bearer " + demotedBearer,
		"admin groups with a non-person sub":   "Bearer " + e.signed("not-a-uuid", []string{idpcrypto.RoleAdmin}, nil),
		"admin groups naming nobody":           "Bearer " + e.signed(uuid.NewString(), []string{idpcrypto.RoleAdmin}, nil),
		"commissioned basic client":            admBasic(agentID, agentSecret),
		"an opaque commissioned token":         "Bearer " + e.mustCommissionToken(`{"contextKind":"desk-delivery","contextId":"d-1"}`).str("token"),
		"desk-admin bearer (configuring only)": "Bearer " + e.signed("desk", []string{idpcrypto.RoleDeskAdmin}, nil),
	}
	for name, auth := range forbidden {
		for _, d := range admDoors() {
			admExpect(t, name+" on "+d.name, e.do(d.method, d.path, "", admAuth(auth)), http.StatusForbidden, "access_denied")
		}
	}

	nonAdminSession := e.sessionOf(plain)
	for _, d := range admDoors() {
		r := e.do(d.method, d.path, "")
		admExpect(t, "no credentials on "+d.name, r, http.StatusUnauthorized, "invalid_credentials")
		if wa := r.header.Get("WWW-Authenticate"); wa != "" {
			t.Errorf("%s: a browser with no session got a challenge %q", d.name, wa)
		}
		admExpect(t, "dead session on "+d.name, e.do(d.method, d.path, "", admSession("not-a-live-session")), http.StatusUnauthorized)
		admExpect(t, "non-admin session on "+d.name, e.do(d.method, d.path, "", admSession(nonAdminSession)), http.StatusForbidden, "access_denied")
		admExpect(t, "not a jwt on "+d.name, e.do(d.method, d.path, "", admAuth("Bearer not-a-jwt")), http.StatusUnauthorized, "invalid_token")
		admExpect(t, "wrong basic secret on "+d.name, e.do(d.method, d.path, "", admAuth(admBasic(e.sysID, "wrong"))), http.StatusUnauthorized, "invalid_client")
		admExpect(t, "unsupported scheme on "+d.name, e.do(d.method, d.path, "", admAuth("Digest abc")), http.StatusUnauthorized, "invalid_client")
	}

	// A duplicated session cookie is no session at all.
	live := e.sessionOf(plain)
	r := e.do(http.MethodGet, "/idp/api/users", "", admHeader("Cookie", "qits-session="+live+"; qits-session="+live))
	admExpect(t, "duplicated session cookie", r, http.StatusUnauthorized, "invalid_credentials")

	// A wrong Basic secret on a Basic-only door carries the realm challenge.
	r = e.do(http.MethodPost, "/idp/api/register-tokens", "", admAuth(admBasic(e.sysID, "wrong")))
	if wa := r.header.Get("WWW-Authenticate"); wa != `Basic realm="qits-platform-idp"` {
		t.Errorf("wrong basic: WWW-Authenticate = %q", wa)
	}
	// A malformed Basic value is an authentication failure, not a server error.
	admExpect(t, "malformed basic", e.do(http.MethodGet, "/idp/api/users", "", admAuth("Basic !!!")), http.StatusUnauthorized, "invalid_client")
}

// UserAdministrationTest#anAdminListsEveryUserSortedByNameWithRolesAndNoCredential.
func TestAdmAdminListsEveryUserSortedWithRolesAndNoCredential(t *testing.T) {
	e := admStart(t)
	admin, adminName := e.person("zz-admin-", idpcrypto.RoleAdmin)
	_, otherName := e.person("aa-other-")

	for name, opt := range map[string]admOpt{
		"session": admSession(e.sessionOf(admin)),
		"bearer":  admBearer(e.cliBearer(admin)),
		"basic":   admAuth(e.sysBasic()),
	} {
		r := e.do(http.MethodGet, "/idp/api/users", "", opt)
		admExpect(t, "list by "+name, r, http.StatusOK)
		if cc := r.header.Get("Cache-Control"); cc != "no-store" {
			t.Errorf("%s: Cache-Control = %q", name, cc)
		}
		rows := r.list()
		var names []string
		for _, row := range rows {
			names = append(names, row["username"].(string))
			var keys []string
			for k := range row {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			if strings.Join(keys, ",") != "createdAt,roles,username" {
				t.Errorf("%s: row keys = %v", name, keys)
			}
			if row["username"] == adminName {
				if got := admStrings(row["roles"]); len(got) != 1 || got[0] != idpcrypto.RoleAdmin {
					t.Errorf("admin roles = %v", got)
				}
				if _, err := time.Parse(time.RFC3339Nano, row["createdAt"].(string)); err != nil {
					t.Errorf("createdAt: %v", err)
				}
			}
			if row["username"] == otherName {
				if got, ok := row["roles"].([]any); !ok || len(got) != 0 {
					t.Errorf("a person without roles answers roles [] not %v", row["roles"])
				}
			}
		}
		if !sort.StringsAreSorted(names) {
			t.Errorf("%s: not sorted by username: %v", name, names)
		}
		if !admContains(names, otherName) || !admContains(names, adminName) {
			t.Errorf("%s: listing misses a user: %v", name, names)
		}
	}
}

// UserAdministrationTest#deletingAUserRemovesItsSessionsRolesFactorsAndTokens,
// UserDeletedPublishTest#aDeletePublishesExactlyOneUserDeletedWithTheAccountsId.
func TestAdmDeletingAUserRemovesItsSessionsAndPublishesOnce(t *testing.T) {
	e := admStart(t)
	ctx := context.Background()
	admin, _ := e.person("admin-", idpcrypto.RoleAdmin)
	adminSession := e.sessionOf(admin)

	mint := e.do(http.MethodPost, "/idp/api/register-tokens", "", admAuth(e.sysBasic()))
	admExpect(t, "mint", mint, http.StatusCreated)
	reg, _, err := e.Registrations.WithToken(ctx, mint.str("token"), "victim", nil, false)
	if err != nil {
		t.Fatalf("register victim: %v", err)
	}
	victim := reg.Account.UserID
	secondSession := e.sessionOf(victim)
	if _, err := e.Devices.Remember(ctx, reg.Account, "Browser/1"); err != nil {
		t.Fatalf("remember: %v", err)
	}
	introspect := func(tok string) int {
		return e.do(http.MethodPost, "/idp/api/sessions/introspect", `{"token":"`+tok+`"}`, admAuth(e.sysBasic())).status
	}
	if introspect(reg.SessionToken) != http.StatusOK || introspect(secondSession) != http.StatusOK {
		t.Fatal("victim sessions should be live before the delete")
	}
	e.Publisher.Events = nil

	admExpect(t, "delete victim", e.do(http.MethodDelete, "/idp/api/users/victim", "", admSession(adminSession)), http.StatusNoContent)

	for _, tok := range []string{reg.SessionToken, secondSession} {
		if got := introspect(tok); got != http.StatusNotFound {
			t.Errorf("victim session introspects %d after delete, want 404", got)
		}
	}
	for table, col := range map[string]string{"idp_user": "id", "idp_user_role": "user_id", "idp_session": "user_id", "idp_device": "user_id"} {
		var n int
		if err := e.Pool.QueryRow(ctx, "SELECT count(*) FROM "+table+" WHERE "+col+" = $1", victim).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if n != 0 {
			t.Errorf("%s still holds %d rows for the deleted user", table, n)
		}
	}
	var consumed *time.Time
	var createdUser *uuid.UUID
	if err := e.Pool.QueryRow(ctx, "SELECT consumed_at, created_user_id FROM idp_register_token WHERE id = $1", mint.str("id")).Scan(&consumed, &createdUser); err != nil {
		t.Fatalf("read register token: %v", err)
	}
	if consumed == nil || createdUser != nil {
		t.Errorf("register token must stay spent and lose only its link: consumed=%v created=%v", consumed, createdUser)
	}
	if len(e.Publisher.Events) != 1 || e.Publisher.Events[0].Name != "UserDeleted" {
		t.Fatalf("want exactly one UserDeleted, got %+v", e.Publisher.Events)
	}
	payload, _ := json.Marshal(e.Publisher.Events[0].Payload)
	if !strings.Contains(string(payload), `"userId":"`+victim.String()+`"`) {
		t.Errorf("UserDeleted payload lacks the account id: %s", payload)
	}

	r := e.do(http.MethodGet, "/idp/api/users", "", admSession(adminSession))
	for _, row := range r.list() {
		if row["username"] == "victim" {
			t.Error("deleted user still listed")
		}
	}
	if introspect(adminSession) != http.StatusOK {
		t.Error("the admin's own session must be untouched")
	}
}

// UserAdministrationTest#anAdminBearerAndTheSystemClientDeleteToo, #anAdminCannotDeleteThemselves,
// #anUnknownUserIs404; UserDeletedPublishTest#theRefusedSelfDeletePublishesNothing, #anUnknownUserPublishesNothing.
func TestAdmDeleteUserByEachCallerAndItsRefusals(t *testing.T) {
	e := admStart(t)
	admin, adminName := e.person("admin-", idpcrypto.RoleAdmin)
	_, first := e.person("first-")
	_, second := e.person("second-")

	admExpect(t, "delete by admin bearer", e.do(http.MethodDelete, "/idp/api/users/"+first, "", admBearer(e.cliBearer(admin))), http.StatusNoContent)
	admExpect(t, "delete by system basic", e.do(http.MethodDelete, "/idp/api/users/"+second, "", admAuth(e.sysBasic())), http.StatusNoContent)

	// A deleted admin's bearer stops working at once though the JWT is unexpired.
	doomed, doomedName := e.person("doomed-", idpcrypto.RoleAdmin)
	doomedBearer := e.cliBearer(doomed)
	admExpect(t, "delete doomed", e.do(http.MethodDelete, "/idp/api/users/"+doomedName, "", admSession(e.sessionOf(admin))), http.StatusNoContent)
	admExpect(t, "deleted admin's bearer", e.do(http.MethodPost, "/idp/api/register-tokens", "", admBearer(doomedBearer)), http.StatusForbidden)

	e.Publisher.Events = nil
	self := e.do(http.MethodDelete, "/idp/api/users/"+adminName, "", admSession(e.sessionOf(admin)))
	admExpect(t, "self delete by session", self, http.StatusConflict, "conflict")
	if d := self.str("error_description"); d != "an admin cannot delete themselves" {
		t.Errorf("self delete description = %q, want Java's %q", d, "an admin cannot delete themselves")
	}
	admExpect(t, "self delete by bearer", e.do(http.MethodDelete, "/idp/api/users/"+adminName, "", admBearer(e.cliBearer(admin))), http.StatusConflict, "conflict")
	admExpect(t, "unknown user", e.do(http.MethodDelete, "/idp/api/users/nobody-"+uuid.NewString(), "", admSession(e.sessionOf(admin))), http.StatusNotFound, "not_found")
	if len(e.Publisher.Events) != 0 {
		t.Errorf("a refused delete published %+v", e.Publisher.Events)
	}
}

// UserSubjectsTest: GET /idp/api/user-subjects.
func TestAdmUserSubjectsAnswerEachAccountsSub(t *testing.T) {
	e := admStart(t)
	admin, _ := e.person("subjects-admin-", idpcrypto.RoleAdmin)
	plain, plainName := e.person("subjects-plain-")
	const door = "/idp/api/user-subjects"

	rowFor := func(r admResp) map[string]any {
		t.Helper()
		var found []map[string]any
		for _, row := range r.list() {
			if row["subject"] == plain.String() {
				found = append(found, row)
			}
		}
		if len(found) != 1 {
			t.Fatalf("want exactly one row for %s, got %v", plain, found)
		}
		return found[0]
	}

	// anAdminBearerListsEachAccountsSubjectAsItsTokensSub, theListingIsSortedByUsername
	r := e.do(http.MethodGet, door, "", admBearer(e.cliBearer(admin)))
	admExpect(t, "admin bearer", r, http.StatusOK)
	if cc := r.header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q", cc)
	}
	row := rowFor(r)
	if len(row) != 2 || row["username"] != plainName {
		t.Errorf("row = %v, want only subject and username", row)
	}
	if sub := admClaims(t, e.cliBearer(plain))["sub"]; sub != row["subject"] {
		t.Errorf("subject %v is not the person's token sub %v", row["subject"], sub)
	}
	var names []string
	for _, x := range r.list() {
		names = append(names, x["username"].(string))
	}
	if !sort.StringsAreSorted(names) {
		t.Errorf("not sorted: %v", names)
	}

	deskOpaque := e.mustCommissionToken(`{"contextKind":"desk-delivery","contextId":"subjects-desk"}`).str("token")
	deskClientID, deskSecret := e.mustCommissionClient("desk-delivery", "subjects-desk")
	readers := map[string]admOpt{
		"admin session":            admSession(e.sessionOf(admin)),
		"system basic":             admAuth(e.sysBasic()),
		"desk-admin signed":        admBearer(e.signed("desk", []string{idpcrypto.RoleDeskAdmin}, nil)),
		"desk-delivery client jwt": admBearer(e.mustClientToken(deskClientID, deskSecret)),
		"system client jwt":        admBearer(e.mustClientToken(e.sysID, e.sysSecret)),
		"system signed":            admBearer(e.signed("svc", []string{idpcrypto.RoleSystem}, nil)),
		"desk-delivery opaque":     admBearer(deskOpaque),
	}
	for name, opt := range readers {
		admExpect(t, name+" reads subjects", e.do(http.MethodGet, door, "", opt), http.StatusOK)
		rowFor(e.do(http.MethodGet, door, "", opt))
	}
	// The desk and system readers widen nothing else: the user listing stays refused.
	for _, name := range []string{"desk-admin signed", "desk-delivery client jwt", "system client jwt", "system signed", "desk-delivery opaque"} {
		admExpect(t, name+" on /users", e.do(http.MethodGet, "/idp/api/users", "", readers[name]), http.StatusForbidden, "access_denied")
	}

	wsID, wsSecret := e.mustCommissionClient("workspace", "subjects-ws")
	demoted, _ := e.person("subjects-demoted-", idpcrypto.RoleAdmin)
	demotedBearer := e.cliBearer(demoted)
	if _, err := e.Pool.Exec(context.Background(), "DELETE FROM idp_user_role WHERE user_id = $1", demoted); err != nil {
		t.Fatal(err)
	}
	refused := map[string]admOpt{
		"agent signed":           admBearer(e.signed("a", []string{idpcrypto.RoleAgent}, nil)),
		"admin-agent signed":     admBearer(e.signed("a", []string{idpcrypto.RoleAdminAgent}, nil)),
		"workspace client jwt":   admBearer(e.mustClientToken(wsID, wsSecret)),
		"plain person":           admBearer(e.cliBearer(plain)),
		"demoted admin":          admBearer(demotedBearer),
		"project-agent opaque":   admBearer(e.mustCommissionToken(`{"contextKind":"project-agent","contextId":"qits-abc-agent"}`).str("token")),
		"workspace-admin opaque": admBearer(e.mustCommissionToken(`{"contextKind":"workspace-admin","contextId":"subjects-wa"}`).str("token")),
		"commissioned basic":     admAuth(admBasic(wsID, wsSecret)),
		"non-admin session":      admSession(e.sessionOf(plain)),
	}
	for name, opt := range refused {
		admExpect(t, name, e.do(http.MethodGet, door, "", opt), http.StatusForbidden, "access_denied")
	}

	// A deleted opaque token did not authenticate: 401, not 403.
	gone := e.mustCommissionToken(`{"contextKind":"desk-delivery","contextId":"subjects-gone"}`)
	admExpect(t, "delete opaque", e.do(http.MethodDelete, "/idp/api/tokens/"+gone.str("tokenId"), "", admAuth(e.sysBasic())), http.StatusNoContent)
	admExpect(t, "deleted opaque", e.do(http.MethodGet, door, "", admBearer(gone.str("token"))), http.StatusUnauthorized, "invalid_token")
	admExpect(t, "no credentials", e.do(http.MethodGet, door, ""), http.StatusUnauthorized)
	admExpect(t, "not a jwt", e.do(http.MethodGet, door, "", admAuth("Bearer not-a-jwt")), http.StatusUnauthorized, "invalid_token")
}

// BearerCallerTest: a bearer naming any issuer but this idp's is refused as unauthenticated.
func TestAdmBearerOfAnotherIssuerIsRefused(t *testing.T) {
	e := admStart(t)
	admin, _ := e.person("admin-", idpcrypto.RoleAdmin)
	good := e.signed(admin.String(), []string{idpcrypto.RoleAdmin}, nil)
	admExpect(t, "derived issuer", e.do(http.MethodGet, "/idp/api/users", "", admBearer(good)), http.StatusOK)
	for _, iss := range []string{"https://qits-platform-idp", "https://evil.example.com", ""} {
		tok := e.signed(admin.String(), []string{idpcrypto.RoleAdmin}, jwt.MapClaims{"iss": iss})
		admExpect(t, "issuer "+iss, e.do(http.MethodGet, "/idp/api/users", "", admBearer(tok)), http.StatusUnauthorized, "invalid_token")
	}
}

// SessionLifetimeTest#aSessionStopsIntrospectingOnceItsDeadlinePasses, plus the
// introspection door's own refusals.
func TestAdmSessionIntrospection(t *testing.T) {
	e := admStart(t)
	ctx := context.Background()
	admin, adminName := e.person("admin-", idpcrypto.RoleAdmin)
	sess := e.sessionOf(admin)
	const door = "/idp/api/sessions/introspect"

	r := e.do(http.MethodPost, door, `{"token":"`+sess+`"}`, admAuth(e.sysBasic()))
	admExpect(t, "live session", r, http.StatusOK)
	body := r.obj()
	if body["userId"] != admin.String() || body["username"] != adminName || r.header.Get("Cache-Control") != "no-store" {
		t.Errorf("introspection = %v (Cache-Control %q)", body, r.header.Get("Cache-Control"))
	}
	if roles := admStrings(body["roles"]); len(roles) != 1 || roles[0] != idpcrypto.RoleAdmin {
		t.Errorf("roles = %v", roles)
	}
	if _, err := time.Parse(time.RFC3339Nano, r.str("expiresAt")); err != nil {
		t.Errorf("expiresAt: %v", err)
	}

	admExpect(t, "unknown token", e.do(http.MethodPost, door, `{"token":"nope"}`, admAuth(e.sysBasic())), http.StatusNotFound, "not_found")
	admExpect(t, "blank token", e.do(http.MethodPost, door, `{"token":"  "}`, admAuth(e.sysBasic())), http.StatusBadRequest, "invalid_request")
	admExpect(t, "malformed body", e.do(http.MethodPost, door, `{`, admAuth(e.sysBasic())), http.StatusBadRequest, "invalid_request")
	admExpect(t, "no body", e.do(http.MethodPost, door, "", admAuth(e.sysBasic())), http.StatusBadRequest, "invalid_request")
	admExpect(t, "no credentials", e.do(http.MethodPost, door, `{"token":"x"}`), http.StatusUnauthorized, "invalid_client")
	wsID, wsSecret := e.mustCommissionClient("workspace", "introspect")
	admExpect(t, "commissioned basic", e.do(http.MethodPost, door, `{"token":"x"}`, admAuth(admBasic(wsID, wsSecret))), http.StatusForbidden, "access_denied")
	admExpect(t, "a bearer", e.do(http.MethodPost, door, `{"token":"x"}`, admBearer(e.cliBearer(admin))), http.StatusUnauthorized, "invalid_client")

	// The deadline passes: the session stops introspecting.
	if _, err := e.Pool.Exec(ctx, "UPDATE idp_session SET expires_at = $1 WHERE user_id = $2", time.Now().Add(-time.Second), admin); err != nil {
		t.Fatal(err)
	}
	admExpect(t, "expired session", e.do(http.MethodPost, door, `{"token":"`+sess+`"}`, admAuth(e.sysBasic())), http.StatusNotFound, "not_found")
	// And a session past its deadline is no admin caller either.
	admExpect(t, "expired session on /users", e.do(http.MethodGet, "/idp/api/users", "", admSession(sess)), http.StatusUnauthorized)
}

// RememberedDevicesTest#aPersonsCliBearerListsAndRevokesItsOwnDevices and its refusals
// (requireSessionOrCLIBearer).
func TestAdmRememberedDevicesCallers(t *testing.T) {
	e := admStart(t)
	ctx := context.Background()
	person, _ := e.person("devices-")
	acct, _, _ := e.Users.ByID(ctx, person)
	if _, err := e.Devices.Remember(ctx, acct, "Browser/1"); err != nil {
		t.Fatal(err)
	}
	const door = "/idp/api/remembered-devices"

	for name, opt := range map[string]admOpt{
		"session":    admSession(e.sessionOf(person)),
		"cli bearer": admBearer(e.cliBearer(person)),
	} {
		r := e.do(http.MethodGet, door, "", opt)
		admExpect(t, name, r, http.StatusOK)
		if len(r.list()) != 1 {
			t.Errorf("%s: want one remembered device, got %s", name, r.raw)
		}
	}

	refused := []struct {
		name string
		opt  admOpt
		want int
		code string
	}{
		{"no credentials", nil, http.StatusUnauthorized, "invalid_credentials"},
		{"basic", admAuth(e.sysBasic()), http.StatusForbidden, "access_denied"},
		{"opaque token", admBearer(e.mustCommissionToken(`{"contextKind":"workspace","contextId":"dev"}`).str("token")), http.StatusForbidden, "access_denied"},
		{"not a jwt", admAuth("Bearer not-a-jwt"), http.StatusUnauthorized, "invalid_token"},
		{"service client jwt", admBearer(e.mustClientToken(e.sysID, e.sysSecret)), http.StatusForbidden, "access_denied"},
		{"workstation jwt", admBearer(e.signed(person.String(), nil, jwt.MapClaims{"credential_type": "workstation"})), http.StatusForbidden, "access_denied"},
		{"cli jwt with a non-uuid sub", admBearer(e.signed("someone", nil, jwt.MapClaims{"credential_type": "cli"})), http.StatusForbidden, "access_denied"},
		{"cli jwt naming nobody", admBearer(e.signed(uuid.NewString(), nil, jwt.MapClaims{"credential_type": "cli"})), http.StatusForbidden, "access_denied"},
	}
	for _, c := range refused {
		var opts []admOpt
		if c.opt != nil {
			opts = append(opts, c.opt)
		}
		admExpect(t, c.name, e.do(http.MethodGet, door, "", opts...), c.want, c.code)
	}
}

// A store that fails answers every admin door with a bare 500 server_error and
// never a hint of the cause. The service client's credential is still served
// from the in-memory registry, so each door gets past authentication first.
func TestAdmStoreFailureIsAServerError(t *testing.T) {
	e := admStart(t)
	ctx := context.Background()
	admin, _ := e.person("admin-", idpcrypto.RoleAdmin)
	adminBearer := e.signed(admin.String(), []string{idpcrypto.RoleAdmin}, nil)
	cliBearer := e.cliBearer(admin)
	session := e.sessionOf(admin)
	tok := e.mustCommissionToken(`{"contextKind":"desk-delivery","contextId":"broken"}`)
	listed := e.do(http.MethodGet, "/idp/api/service-clients", "", admAuth(e.sysBasic()))
	admExpect(t, "warm the registry", listed, http.StatusOK)

	var schema string
	if err := e.Pool.QueryRow(ctx, "SELECT current_schema()").Scan(&schema); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Pool.Exec(ctx, "ALTER SCHEMA "+schema+" RENAME TO "+schema+"_gone"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = e.Pool.Exec(context.Background(), "ALTER SCHEMA "+schema+"_gone RENAME TO "+schema) })

	for _, c := range []struct {
		method, path, body string
		opt                admOpt
	}{
		{http.MethodPost, "/idp/api/register-tokens", "", admAuth(e.sysBasic())},
		{http.MethodGet, "/idp/api/register-tokens/" + uuid.NewString(), "", admAuth(e.sysBasic())},
		{http.MethodGet, "/idp/api/register-tokens", "", admBearer(adminBearer)},
		{http.MethodDelete, "/idp/api/register-tokens/" + uuid.NewString(), "", admBearer(adminBearer)},
		{http.MethodGet, "/idp/api/users", "", admAuth(e.sysBasic())},
		{http.MethodGet, "/idp/api/users", "", admBearer(adminBearer)},
		{http.MethodGet, "/idp/api/users", "", admSession(session)},
		{http.MethodDelete, "/idp/api/users/someone", "", admAuth(e.sysBasic())},
		{http.MethodGet, "/idp/api/user-subjects", "", admAuth(e.sysBasic())},
		{http.MethodGet, "/idp/api/user-subjects", "", admBearer(tok.str("token"))},
		{http.MethodPost, "/idp/api/sessions/introspect", `{"token":"x"}`, admAuth(e.sysBasic())},
		{http.MethodPost, "/idp/api/clients", `{"contextKind":"workspace","contextId":"x"}`, admAuth(e.sysBasic())},
		{http.MethodGet, "/idp/api/clients", "", admAuth(e.sysBasic())},
		{http.MethodPut, "/idp/api/clients/dyn-x/git-refs", `{"gitRefs":[]}`, admAuth(e.sysBasic())},
		{http.MethodPost, "/idp/api/tokens", `{"contextKind":"workspace","contextId":"x"}`, admAuth(e.sysBasic())},
		{http.MethodPost, "/idp/api/tokens/introspect", `{"token":"qits_tok_x"}`, admAuth(e.sysBasic())},
		{http.MethodGet, "/idp/api/tokens", "", admAuth(e.sysBasic())},
		{http.MethodPut, "/idp/api/tokens/" + uuid.NewString() + "/git-refs", `{"gitRefs":[]}`, admAuth(e.sysBasic())},
		{http.MethodDelete, "/idp/api/tokens/" + uuid.NewString(), "", admAuth(e.sysBasic())},
		{http.MethodDelete, "/idp/api/tokens/" + uuid.NewString(), "", admBearer(tok.str("token"))},
		{http.MethodPost, "/idp/api/service-clients", `{"clientId":"svc-x"}`, admAuth(e.sysBasic())},
		{http.MethodPost, "/idp/api/service-clients/svc-x/secret", "", admAuth(e.sysBasic())},
		{http.MethodGet, "/idp/api/service-clients", "", admAuth(e.sysBasic())},
		{http.MethodGet, "/idp/api/service-clients", "", admBearer(tok.str("token"))},
		{http.MethodGet, "/idp/api/service-clients/svc-x", "", admAuth(e.sysBasic())},
		{http.MethodDelete, "/idp/api/service-clients/svc-x", "", admAuth(e.sysBasic())},
		{http.MethodPost, "/idp/api/gc/service-clients", `{"claims":[{"clientId":"a"}]}`, admAuth(e.sysBasic())},
		{http.MethodGet, "/idp/api/remembered-devices", "", admSession(session)},
		{http.MethodGet, "/idp/api/remembered-devices", "", admBearer(cliBearer)},
	} {
		r := e.do(c.method, c.path, c.body, c.opt)
		admExpect(t, c.method+" "+c.path, r, http.StatusInternalServerError, "server_error")
		if strings.Contains(string(r.raw), "does not exist") {
			t.Errorf("%s %s leaks the cause: %s", c.method, c.path, r.raw)
		}
	}
}
