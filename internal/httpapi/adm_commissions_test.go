package httpapi_test

import (
	"context"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
)

// CommissionedClientsTest, CommissionedCredentialIT: POST/GET/DELETE /idp/api/clients.
func TestAdmCommissionedClientLifecycle(t *testing.T) {
	e := admStart(t)
	ctx := context.Background()

	// theSecretIsReturnedOnceAndTheRowHoldsOnlyAHash, theClientIdIsReadableAndIsNoServiceClientsName
	r := e.commissionClient(e.sysBasic(), `{"contextKind":"workspace","contextId":"Ws 1101","claims":{"project":"proj-a"}}`)
	admExpect(t, "commission", r, http.StatusCreated)
	if r.header.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q", r.header.Get("Cache-Control"))
	}
	body := r.obj()
	clientID, secret := r.str("clientId"), r.str("secret")
	if !strings.HasPrefix(clientID, "dyn-workspace-ws-1101-") || secret == "" {
		t.Fatalf("commission answer = %v", body)
	}
	if body["owner"] != e.sysID || body["contextKind"] != "workspace" || body["contextId"] != "Ws 1101" || body["gitRefs"] != nil {
		t.Errorf("commission answer = %v", body)
	}
	if claims, _ := body["claims"].(map[string]any); claims["project"] != "proj-a" || len(claims) != 1 {
		t.Errorf("claims = %v", body["claims"])
	}
	var hash string
	if err := e.Pool.QueryRow(ctx, "SELECT secret_hash FROM idp_client WHERE client_id = $1", clientID).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "sha-256:") || strings.Contains(hash, secret) {
		t.Errorf("row holds %q", hash)
	}

	// aCommissionStatesWhatItsContextIsAboutAndTheTokenCarriesIt,
	// aCommissionedTokenNamesItselfAndNotTheOwnerThatCommissionedIt
	claims := admClaims(t, e.mustClientToken(clientID, secret))
	groups := admStrings(claims["groups"])
	if claims["sub"] != clientID || claims["project"] != "proj-a" || claims["workspace"] != nil ||
		!admContains(groups, idpcrypto.RoleAgent) || !admContains(groups, "clients/"+clientID) || admContains(groups, "clients/"+e.sysID) {
		t.Errorf("commissioned token claims = %v", claims)
	}

	// theListingShowsTheCallersOwnCommissionsAndNoOthers
	otherSecret := e.createServiceClient("other-owner")
	theirs := e.commissionClient(admBasic("other-owner", otherSecret), `{"contextKind":"workspace","contextId":"theirs"}`)
	admExpect(t, "their commission", theirs, http.StatusCreated)
	listed := e.do(http.MethodGet, "/idp/api/clients", "", admAuth(e.sysBasic()))
	admExpect(t, "list", listed, http.StatusOK)
	var ids []string
	for _, row := range listed.list() {
		ids = append(ids, row["clientId"].(string))
		if _, leaked := row["secret"]; leaked {
			t.Errorf("listing leaks a secret: %v", row)
		}
		if row["clientId"] == clientID {
			if c, _ := row["claims"].(map[string]any); c["project"] != "proj-a" {
				t.Errorf("listing claims = %v", row["claims"])
			}
		}
	}
	if !admContains(ids, clientID) || admContains(ids, theirs.str("clientId")) {
		t.Errorf("listing = %v", ids)
	}

	// A workspace commission holds qits:agent: it may list (its own, none) but never commission.
	wsList := e.do(http.MethodGet, "/idp/api/clients", "", admAuth(admBasic(clientID, secret)))
	admExpect(t, "agent lists", wsList, http.StatusOK)
	if len(wsList.list()) != 0 {
		t.Errorf("a commission owns nothing: %s", wsList.raw)
	}
	// aCommissionedClientMayNotCommissionAnother
	admExpect(t, "commission by a commission", e.commissionClient(admBasic(clientID, secret), `{"contextKind":"workspace","contextId":"x"}`), http.StatusForbidden, "access_denied")
	spreadID, spreadSecret := e.mustCommissionClient("spread-kind", "s")
	admExpect(t, "a kind with no role lists", e.do(http.MethodGet, "/idp/api/clients", "", admAuth(admBasic(spreadID, spreadSecret))), http.StatusForbidden, "access_denied")
	// A commission may not decommission another one.
	admExpect(t, "decommission by another commission", e.do(http.MethodDelete, "/idp/api/clients/"+clientID, "", admAuth(admBasic(spreadID, spreadSecret))), http.StatusForbidden, "access_denied")

	// onlyTheOwnerMayDecommission
	admExpect(t, "decommission by another owner", e.do(http.MethodDelete, "/idp/api/clients/"+clientID, "", admAuth(admBasic("other-owner", otherSecret))), http.StatusNotFound, "not_found")
	e.mustClientToken(clientID, secret)
	// decommissioningStopsTheMintingImmediately
	admExpect(t, "decommission by owner", e.do(http.MethodDelete, "/idp/api/clients/"+clientID, "", admAuth(e.sysBasic())), http.StatusNoContent)
	admExpect(t, "mint after decommission", e.clientToken(clientID, secret), http.StatusUnauthorized)

	// aContextMayHandItsOwnCredentialBack
	admExpect(t, "hand back", e.do(http.MethodDelete, "/idp/api/clients/"+spreadID, "", admAuth(admBasic(spreadID, spreadSecret))), http.StatusNoContent)
	admExpect(t, "mint after hand back", e.clientToken(spreadID, spreadSecret), http.StatusUnauthorized)

	// decommissioningSomethingThatIsNotThereIsNotAnError
	admExpect(t, "nothing there", e.do(http.MethodDelete, "/idp/api/clients/dyn-nothing-here-Aaaa", "", admAuth(e.sysBasic())), http.StatusNotFound, "not_found")
	admExpect(t, "a service client id", e.do(http.MethodDelete, "/idp/api/clients/other-owner", "", admAuth(e.sysBasic())), http.StatusNotFound)

	// everyVerbNeedsTheCallersOwnCredentials
	nobody := e.commissionClient("", `{"contextKind":"workspace","contextId":"x"}`)
	admExpect(t, "commission with no header", nobody, http.StatusUnauthorized, "invalid_client")
	if wa := nobody.header.Get("WWW-Authenticate"); wa != `Basic realm="qits-platform-idp"` {
		t.Errorf("WWW-Authenticate = %q", wa)
	}
	admExpect(t, "list with no header", e.do(http.MethodGet, "/idp/api/clients", ""), http.StatusUnauthorized)
	admExpect(t, "delete with no header", e.do(http.MethodDelete, "/idp/api/clients/dyn-anon", ""), http.StatusUnauthorized)
	admExpect(t, "wrong secret", e.commissionClient(admBasic(e.sysID, "wrong"), `{"contextKind":"workspace","contextId":"x"}`), http.StatusUnauthorized)
	admExpect(t, "unknown client", e.commissionClient(admBasic("never-made", "x"), `{"contextKind":"workspace","contextId":"x"}`), http.StatusUnauthorized)
	admExpect(t, "a bearer lists", e.do(http.MethodGet, "/idp/api/clients", "", admBearer(e.mustClientToken(e.sysID, e.sysSecret))), http.StatusUnauthorized)
}

// CommissionRefusalsIT, CommissionedClientsTest#aCommissionNeedsAContextItCanNameInAClientId,
// #aCommissionMayNotWidenItselfToTheWildcard, #aCommissionMayNotInventAClaimName,
// #aCommissionThatStatesNothingCarriesNoClaimsAtAll; CommissionedGitRefsTest#aCommissionMayNotStateItsOwnContextIdAsAClaim.
func TestAdmCommissionClientRefusesABadBody(t *testing.T) {
	e := admStart(t)
	for name, body := range map[string]string{
		"malformed json":         `{`,
		"no body":                ``,
		"no contextKind":         `{"contextId":"x"}`,
		"bad contextKind":        `{"contextKind":"Has Spaces","contextId":"x"}`,
		"no contextId":           `{"contextKind":"workspace"}`,
		"too long contextId":     `{"contextKind":"workspace","contextId":"` + strings.Repeat("a", 257) + `"}`,
		"repo-read is no client": `{"contextKind":"repo-read","contextId":"x"}`,
		"wildcard claim":         `{"contextKind":"workspace","contextId":"x","claims":{"project":"*"}}`,
		"invented claim":         `{"contextKind":"workspace","contextId":"x","claims":{"role":"admin"}}`,
		"context id as a claim":  `{"contextKind":"workspace","contextId":"x","claims":{"context_id":"x"}}`,
		"bad git ref":            `{"contextKind":"workspace","contextId":"x","gitRefs":["main"]}`,
		"duplicate git ref":      `{"contextKind":"workspace","contextId":"x","gitRefs":["refs/heads/a","refs/heads/a"]}`,
		"inner wildcard ref":     `{"contextKind":"workspace","contextId":"x","gitRefs":["refs/heads/*/a"]}`,
	} {
		admExpect(t, name, e.commissionClient(e.sysBasic(), body), http.StatusBadRequest, "invalid_request")
	}
	r := e.commissionClient(e.sysBasic(), `{"contextKind":"workspace","contextId":"plain"}`)
	admExpect(t, "states nothing", r, http.StatusCreated)
	if c, ok := r.obj()["claims"].(map[string]any); !ok || len(c) != 0 {
		t.Errorf("a commission stating nothing answers claims {} not %v", r.obj()["claims"])
	}
	claims := admClaims(t, e.mustClientToken(r.str("clientId"), r.str("secret")))
	for _, k := range idpcrypto.GrantableClaimNames {
		if _, has := claims[k]; has {
			t.Errorf("token carries %s it never stated", k)
		}
	}
	if _, has := claims["git_refs"]; has {
		t.Error("a commission stating no list carries no git_refs")
	}
}

// agent_id (qits-5274) reaches the introspection answer and the JWT a service
// reads, and changes no role: a standing agent's token with it has the roles
// and the claims of one without it, and still no agent claim.
func TestAdmAgentIDNamesTheAgentAndGivesNothing(t *testing.T) {
	e := admStart(t)
	const id = "00000000-0000-4000-8000-0000000000a1"
	introspect := func(claims string) (map[string]any, map[string]any) {
		t.Helper()
		r := e.mustCommissionToken(`{"contextKind":"project-agent","contextId":"qits-developer","claims":` + claims + `,"gitRefs":[]}`)
		in := e.do(http.MethodPost, "/idp/api/tokens/introspect", `{"token":"`+r.str("token")+`"}`, admAuth(e.sysBasic()))
		admExpect(t, "introspect", in, http.StatusOK)
		return in.obj(), admClaims(t, in.str("accessToken"))
	}
	_, before := introspect(`{"project":"p-1"}`)
	// The same token, rotated in place, as a renewal does.
	answer, after := introspect(`{"project":"p-1","agent_id":"` + id + `"}`)
	if said, _ := answer["claims"].(map[string]any); said["agent_id"] != id {
		t.Errorf("introspection claims = %v", answer["claims"])
	}
	if after["agent_id"] != id {
		t.Errorf("jwt = %v", after)
	}
	delete(after, "agent_id")
	for _, k := range []string{"iat", "exp", "jti"} {
		delete(before, k)
		delete(after, k)
	}
	if !reflect.DeepEqual(before, after) {
		t.Errorf("agent_id changed more than itself:\n%v\n%v", before, after)
	}
}

// CommissionedGitRefsTest: PUT /idp/api/clients/{clientId}/git-refs.
func TestAdmReplaceCommissionedClientGitRefs(t *testing.T) {
	e := admStart(t)
	r := e.commissionClient(e.sysBasic(), `{"contextKind":"workspace","contextId":"refs","gitRefs":["refs/heads/epic/e-1"]}`)
	admExpect(t, "commission", r, http.StatusCreated)
	clientID, secret := r.str("clientId"), r.str("secret")
	if refs := admStrings(r.obj()["gitRefs"]); len(refs) != 1 || refs[0] != "refs/heads/epic/e-1" {
		t.Errorf("gitRefs = %v", refs)
	}
	if refs := admStrings(admClaims(t, e.mustClientToken(clientID, secret))["git_refs"]); len(refs) != 1 {
		t.Errorf("token git_refs = %v", refs)
	}
	path := "/idp/api/clients/" + clientID + "/git-refs"

	// theOwnerReplacesTheListAndTheNextTokenCarriesIt
	put := e.do(http.MethodPut, path, `{"gitRefs":["refs/heads/epic/e-2","refs/heads/automation/*"]}`, admAuth(e.sysBasic()))
	admExpect(t, "replace", put, http.StatusOK)
	if refs := admStrings(put.obj()["gitRefs"]); len(refs) != 2 || refs[0] != "refs/heads/epic/e-2" {
		t.Errorf("replaced = %v", refs)
	}
	if refs := admStrings(admClaims(t, e.mustClientToken(clientID, secret))["git_refs"]); len(refs) != 2 {
		t.Errorf("next token git_refs = %v", refs)
	}
	// anEmptyListIsPushNothingAndReachesTheToken
	put = e.do(http.MethodPut, path, `{"gitRefs":[]}`, admAuth(e.sysBasic()))
	admExpect(t, "empty list", put, http.StatusOK)
	if refs, ok := put.obj()["gitRefs"].([]any); !ok || len(refs) != 0 {
		t.Errorf("empty list answered %v", put.obj()["gitRefs"])
	}
	if refs, ok := admClaims(t, e.mustClientToken(clientID, secret))["git_refs"].([]any); !ok || len(refs) != 0 {
		t.Errorf("token git_refs after empty = %v", refs)
	}

	// onlyTheOwnerMayReplaceTheList, aReplaceMustStateAValidList
	otherSecret := e.createServiceClient("other-owner")
	admExpect(t, "other owner", e.do(http.MethodPut, path, `{"gitRefs":[]}`, admAuth(admBasic("other-owner", otherSecret))), http.StatusNotFound, "not_found")
	admExpect(t, "no such client", e.do(http.MethodPut, "/idp/api/clients/dyn-none/git-refs", `{"gitRefs":[]}`, admAuth(e.sysBasic())), http.StatusNotFound, "not_found")
	admExpect(t, "no list", e.do(http.MethodPut, path, `{}`, admAuth(e.sysBasic())), http.StatusBadRequest, "invalid_request")
	admExpect(t, "malformed", e.do(http.MethodPut, path, `{`, admAuth(e.sysBasic())), http.StatusBadRequest, "invalid_request")
	admExpect(t, "invalid ref", e.do(http.MethodPut, path, `{"gitRefs":["nope"]}`, admAuth(e.sysBasic())), http.StatusBadRequest, "invalid_request")
	admExpect(t, "commissioned caller", e.do(http.MethodPut, path, `{"gitRefs":[]}`, admAuth(admBasic(clientID, secret))), http.StatusForbidden, "access_denied")
	admExpect(t, "no credentials", e.do(http.MethodPut, path, `{"gitRefs":[]}`), http.StatusUnauthorized)
}

// CommissionedTokensApiTest, ReleaseStepTokensTest: POST/GET/PUT/DELETE /idp/api/tokens.
func TestAdmCommissionedTokenLifecycle(t *testing.T) {
	e := admStart(t)
	ctx := context.Background()

	// theValueIsAPrefixedOpaqueTokenAndTheSubjectReadsLikeAClientId, aCommissionWithoutExpiresInHasNoExpiry
	r := e.mustCommissionToken(`{"contextKind":"workspace","contextId":"Tok 1","claims":{"agent":"ag-1","repository":"repo-1"}}`)
	if r.header.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q", r.header.Get("Cache-Control"))
	}
	body := r.obj()
	token, tokenID, subject := r.str("token"), r.str("tokenId"), r.str("subject")
	if !strings.HasPrefix(token, idpcrypto.TokenValuePrefix) || !strings.HasPrefix(subject, "tok-workspace-tok-1-") ||
		body["owner"] != e.sysID || body["expiresAt"] != nil || body["gitRefs"] != nil {
		t.Fatalf("commission answer = %v", body)
	}
	if _, err := uuid.Parse(tokenID); err != nil {
		t.Fatalf("tokenId %q: %v", tokenID, err)
	}

	// introspectionAnswersTheTokenAndAJwtMintedAsForACommissionedClient,
	// anAgentClaimStatedOnTheTokenReachesTheIntrospectionJwt, aTokenThatStatedNoRefsCarriesNoGitRefsClaim,
	// aRepositoryClaimReachesTheRowTheListingAndTheJwt
	in := e.do(http.MethodPost, "/idp/api/tokens/introspect", `{"token":"`+token+`"}`, admAuth(e.sysBasic()))
	admExpect(t, "introspect", in, http.StatusOK)
	ib := in.obj()
	roles := admStrings(ib["roles"])
	if ib["tokenId"] != tokenID || ib["subject"] != subject || len(roles) != 2 || roles[0] != idpcrypto.RoleAgent || roles[1] != "clients/"+subject {
		t.Errorf("introspection = %v", ib)
	}
	if ib["expiresIn"].(float64) != 300 || ib["expiresAt"] != nil || in.header.Get("Cache-Control") != "no-store" {
		t.Errorf("introspection expiry = %v / %v", ib["expiresIn"], ib["expiresAt"])
	}
	jc := admClaims(t, in.str("accessToken"))
	if jc["sub"] != subject || jc["agent"] != "ag-1" || jc["repository"] != "repo-1" || jc["context_kind"] != "workspace" || jc["git_refs"] != nil {
		t.Errorf("introspection jwt = %v", jc)
	}

	// onlyAServiceClientIntrospects, aTokenCannotAuthenticateToCommission
	wsID, wsSecret := e.mustCommissionClient("workspace", "w")
	admExpect(t, "commissioned introspects", e.do(http.MethodPost, "/idp/api/tokens/introspect", `{"token":"`+token+`"}`, admAuth(admBasic(wsID, wsSecret))), http.StatusForbidden, "access_denied")
	admExpect(t, "a token introspects", e.do(http.MethodPost, "/idp/api/tokens/introspect", `{"token":"`+token+`"}`, admBearer(token)), http.StatusUnauthorized, "invalid_client")
	admExpect(t, "unknown token", e.do(http.MethodPost, "/idp/api/tokens/introspect", `{"token":"qits_tok_nope"}`, admAuth(e.sysBasic())), http.StatusNotFound, "not_found")
	admExpect(t, "blank token", e.do(http.MethodPost, "/idp/api/tokens/introspect", `{"token":""}`, admAuth(e.sysBasic())), http.StatusBadRequest, "invalid_request")
	admExpect(t, "malformed introspect", e.do(http.MethodPost, "/idp/api/tokens/introspect", `[`, admAuth(e.sysBasic())), http.StatusBadRequest, "invalid_request")
	admExpect(t, "a token commissions", e.do(http.MethodPost, "/idp/api/tokens", `{"contextKind":"workspace","contextId":"x"}`, admBearer(token)), http.StatusUnauthorized)
	// aCommissionedClientMayNotCommissionAToken
	admExpect(t, "commissioned commissions", e.do(http.MethodPost, "/idp/api/tokens", `{"contextKind":"ci-run","contextId":"x"}`, admAuth(admBasic(wsID, wsSecret))), http.StatusForbidden, "access_denied")

	// theListingIsTheOwnersOwnAndNeverCarriesAValue, theListingAcceptsTheAgentRoleAndRefusesACallerWithNeither
	otherSecret := e.createServiceClient("other-owner")
	theirs := e.do(http.MethodPost, "/idp/api/tokens", `{"contextKind":"workspace","contextId":"theirs"}`, admAuth(admBasic("other-owner", otherSecret)))
	admExpect(t, "their token", theirs, http.StatusCreated)
	listed := e.do(http.MethodGet, "/idp/api/tokens", "", admAuth(e.sysBasic()))
	admExpect(t, "list", listed, http.StatusOK)
	var ids []string
	for _, row := range listed.list() {
		ids = append(ids, row["tokenId"].(string))
		if _, leaked := row["token"]; leaked {
			t.Errorf("listing carries a value: %v", row)
		}
		if row["tokenId"] == tokenID {
			if c, _ := row["claims"].(map[string]any); c["repository"] != "repo-1" {
				t.Errorf("listing claims = %v", row["claims"])
			}
		}
	}
	if !admContains(ids, tokenID) || admContains(ids, theirs.str("tokenId")) {
		t.Errorf("listing = %v", ids)
	}
	admExpect(t, "agent lists", e.do(http.MethodGet, "/idp/api/tokens", "", admAuth(admBasic(wsID, wsSecret))), http.StatusOK)
	ciID, ciSecret := e.mustCommissionClient("ci-run", "ci")
	admExpect(t, "ci-run lists", e.do(http.MethodGet, "/idp/api/tokens", "", admAuth(admBasic(ciID, ciSecret))), http.StatusForbidden, "access_denied")
	admExpect(t, "nobody lists", e.do(http.MethodGet, "/idp/api/tokens", ""), http.StatusUnauthorized)

	// theOwnerReplacesAndTheNextIntrospectionCarriesTheNewRefs, anEmptyListMeansPushNothing
	refsPath := "/idp/api/tokens/" + tokenID + "/git-refs"
	put := e.do(http.MethodPut, refsPath, `{"gitRefs":["refs/heads/automation/a"]}`, admAuth(e.sysBasic()))
	admExpect(t, "replace refs", put, http.StatusOK)
	if refs := admStrings(put.obj()["gitRefs"]); len(refs) != 1 {
		t.Errorf("replaced refs = %v", refs)
	}
	in = e.do(http.MethodPost, "/idp/api/tokens/introspect", `{"token":"`+token+`"}`, admAuth(e.sysBasic()))
	if refs := admStrings(admClaims(t, in.str("accessToken"))["git_refs"]); len(refs) != 1 || refs[0] != "refs/heads/automation/a" {
		t.Errorf("introspected git_refs = %v", refs)
	}
	put = e.do(http.MethodPut, refsPath, `{"gitRefs":[]}`, admAuth(e.sysBasic()))
	admExpect(t, "empty refs", put, http.StatusOK)
	if refs, ok := put.obj()["gitRefs"].([]any); !ok || len(refs) != 0 {
		t.Errorf("empty refs answered %v", put.obj()["gitRefs"])
	}
	// aCommissionedClientMayNotReplaceGitRefs and the door's other refusals
	admExpect(t, "commissioned replaces", e.do(http.MethodPut, refsPath, `{"gitRefs":[]}`, admAuth(admBasic(wsID, wsSecret))), http.StatusForbidden, "access_denied")
	admExpect(t, "other owner replaces", e.do(http.MethodPut, refsPath, `{"gitRefs":[]}`, admAuth(admBasic("other-owner", otherSecret))), http.StatusNotFound, "not_found")
	admExpect(t, "bad token id", e.do(http.MethodPut, "/idp/api/tokens/not-a-uuid/git-refs", `{"gitRefs":[]}`, admAuth(e.sysBasic())), http.StatusNotFound, "not_found")
	admExpect(t, "malformed refs", e.do(http.MethodPut, refsPath, `{`, admAuth(e.sysBasic())), http.StatusBadRequest, "invalid_request")
	admExpect(t, "no list", e.do(http.MethodPut, refsPath, `{}`, admAuth(e.sysBasic())), http.StatusBadRequest, "invalid_request")
	admExpect(t, "no credentials", e.do(http.MethodPut, refsPath, `{"gitRefs":[]}`), http.StatusUnauthorized)

	// onlyTheOwnerDeletesAndTheNextIntrospectionRefusesIt
	admExpect(t, "other owner deletes", e.do(http.MethodDelete, "/idp/api/tokens/"+tokenID, "", admAuth(admBasic("other-owner", otherSecret))), http.StatusNotFound, "not_found")
	admExpect(t, "bad id deletes", e.do(http.MethodDelete, "/idp/api/tokens/not-a-uuid", "", admAuth(e.sysBasic())), http.StatusNotFound, "not_found")
	admExpect(t, "nobody deletes", e.do(http.MethodDelete, "/idp/api/tokens/"+tokenID, ""), http.StatusUnauthorized)
	admExpect(t, "commissioned deletes", e.do(http.MethodDelete, "/idp/api/tokens/"+tokenID, "", admAuth(admBasic(wsID, wsSecret))), http.StatusForbidden)
	admExpect(t, "owner deletes", e.do(http.MethodDelete, "/idp/api/tokens/"+tokenID, "", admAuth(e.sysBasic())), http.StatusNoContent)
	admExpect(t, "introspect deleted", e.do(http.MethodPost, "/idp/api/tokens/introspect", `{"token":"`+token+`"}`, admAuth(e.sysBasic())), http.StatusNotFound)
	admExpect(t, "delete twice", e.do(http.MethodDelete, "/idp/api/tokens/"+tokenID, "", admAuth(e.sysBasic())), http.StatusNotFound)

	// aTokenMayHandItselfBackAndNothingElse
	mine := e.mustCommissionToken(`{"contextKind":"workspace","contextId":"self"}`)
	other := e.mustCommissionToken(`{"contextKind":"workspace","contextId":"else"}`)
	admExpect(t, "token deletes another", e.do(http.MethodDelete, "/idp/api/tokens/"+other.str("tokenId"), "", admBearer(mine.str("token"))), http.StatusNotFound, "not_found")
	admExpect(t, "token deletes a bad id", e.do(http.MethodDelete, "/idp/api/tokens/nope", "", admBearer(mine.str("token"))), http.StatusNotFound, "not_found")
	admExpect(t, "a jwt deletes", e.do(http.MethodDelete, "/idp/api/tokens/"+mine.str("tokenId"), "", admBearer(e.mustClientToken(e.sysID, e.sysSecret))), http.StatusUnauthorized, "invalid_client")
	admExpect(t, "an unknown token deletes", e.do(http.MethodDelete, "/idp/api/tokens/"+mine.str("tokenId"), "", admBearer("qits_tok_unknown")), http.StatusUnauthorized, "invalid_client")
	admExpect(t, "token hands itself back", e.do(http.MethodDelete, "/idp/api/tokens/"+mine.str("tokenId"), "", admBearer(mine.str("token"))), http.StatusNoContent)
	var n int
	_ = e.Pool.QueryRow(ctx, "SELECT count(*) FROM idp_token WHERE id = $1", mine.str("tokenId")).Scan(&n)
	if n != 0 {
		t.Error("handed-back token still stored")
	}

	// The owner is gone: the token stops introspecting.
	orphan := e.do(http.MethodPost, "/idp/api/tokens", `{"contextKind":"workspace","contextId":"orphan"}`, admAuth(admBasic("other-owner", otherSecret)))
	admExpect(t, "orphan", orphan, http.StatusCreated)
	if err := e.ServiceClients.Delete(ctx, "other-owner", ""); err != nil {
		t.Fatal(err)
	}
	admExpect(t, "owner gone", e.do(http.MethodPost, "/idp/api/tokens/introspect", `{"token":"`+orphan.str("token")+`"}`, admAuth(e.sysBasic())), http.StatusNotFound, "not_found")
}

// CommissionedTokensApiTest#aProjectAgentTokenHasItsContextAsItsSubjectAndTheAgentRole,
// #theSameOwnerCommissioningAgainRotatesTheOneRowInPlace, #anAdminWorkspaceTokenIntrospectsWithTheAdminAgentRole,
// #anAgentClaimOfStarIsRefused; ReleaseStepTokensTest expiry scenarios.
func TestAdmCommissionedTokenKindsAndExpiry(t *testing.T) {
	e := admStart(t)
	ctx := context.Background()
	introspect := func(tok string) admResp {
		return e.do(http.MethodPost, "/idp/api/tokens/introspect", `{"token":"`+tok+`"}`, admAuth(e.sysBasic()))
	}

	first := e.mustCommissionToken(`{"contextKind":"project-agent","contextId":"qits-abcdef-agent"}`)
	if first.str("subject") != "tok-project-agent-qits-abcdef-agent" {
		t.Errorf("project-agent subject = %q", first.str("subject"))
	}
	again := e.mustCommissionToken(`{"contextKind":"project-agent","contextId":"qits-abcdef-agent"}`)
	if again.str("tokenId") != first.str("tokenId") || again.str("token") == first.str("token") {
		t.Errorf("recommission must rotate the one row in place: %s vs %s", first.raw, again.raw)
	}
	admExpect(t, "rotated-away value", introspect(first.str("token")), http.StatusNotFound)
	if roles := admStrings(introspect(again.str("token")).obj()["roles"]); len(roles) != 2 || roles[0] != idpcrypto.RoleAgent {
		t.Errorf("project-agent roles = %v", roles)
	}

	wa := e.mustCommissionToken(`{"contextKind":"workspace-admin","contextId":"wa"}`)
	if roles := admStrings(introspect(wa.str("token")).obj()["roles"]); len(roles) != 3 || roles[1] != idpcrypto.RoleAdminAgent {
		t.Errorf("workspace-admin roles = %v", roles)
	}

	// aServiceClientCommissionsACiRunTokenThatPushesOnlyItsAutomationBranch, anExpiryIsAnsweredListedAndIntrospected,
	// theIntrospectionJwtIsCutToWhatTheTokenHasLeft
	ci := e.mustCommissionToken(`{"contextKind":"ci-run","contextId":"step-1","gitRefs":["refs/heads/automation/step-1"],"expiresIn":120}`)
	exp, err := time.Parse(time.RFC3339Nano, ci.str("expiresAt"))
	if err != nil || time.Until(exp) > 121*time.Second || time.Until(exp) < 100*time.Second {
		t.Fatalf("expiresAt = %q (%v)", ci.str("expiresAt"), err)
	}
	in := introspect(ci.str("token"))
	admExpect(t, "ci-run introspects", in, http.StatusOK)
	ib := in.obj()
	if roles := admStrings(ib["roles"]); len(roles) != 2 || roles[0] != idpcrypto.RoleCIRun {
		t.Errorf("ci-run roles = %v", roles)
	}
	if ib["expiresAt"] != ci.str("expiresAt") || ib["expiresIn"].(float64) > 120 || ib["expiresIn"].(float64) < 100 {
		t.Errorf("ci-run expiry = %v / %v", ib["expiresAt"], ib["expiresIn"])
	}
	if refs := admStrings(admClaims(t, in.str("accessToken"))["git_refs"]); len(refs) != 1 || refs[0] != "refs/heads/automation/step-1" {
		t.Errorf("ci-run git_refs = %v", refs)
	}
	listed := e.do(http.MethodGet, "/idp/api/tokens", "", admAuth(e.sysBasic()))
	found := false
	for _, row := range listed.list() {
		if row["tokenId"] == ci.str("tokenId") {
			found = row["expiresAt"] == ci.str("expiresAt")
		}
	}
	if !found {
		t.Errorf("listing lacks the expiry: %s", listed.raw)
	}
	if put := e.do(http.MethodPut, "/idp/api/tokens/"+ci.str("tokenId")+"/git-refs", `{"gitRefs":[]}`, admAuth(e.sysBasic())); put.obj()["expiresAt"] != ci.str("expiresAt") {
		t.Errorf("replace answer lost expiresAt: %s", put.raw)
	}

	// anExpiredTokenIsRefusedEverywhereButStillListedForItsOwner
	if _, err := e.Pool.Exec(ctx, "UPDATE idp_token SET expires_at = $1 WHERE id = $2", time.Now().Add(-time.Minute), ci.str("tokenId")); err != nil {
		t.Fatal(err)
	}
	admExpect(t, "expired introspects", introspect(ci.str("token")), http.StatusNotFound)
	admExpect(t, "expired reads service clients", e.do(http.MethodGet, "/idp/api/service-clients", "", admBearer(ci.str("token"))), http.StatusUnauthorized, "invalid_token")
	stillListed := false
	for _, row := range e.do(http.MethodGet, "/idp/api/tokens", "", admAuth(e.sysBasic())).list() {
		stillListed = stillListed || row["tokenId"] == ci.str("tokenId")
	}
	if !stillListed {
		t.Error("an expired token is still listed for its owner")
	}

	// Commission refusals.
	for name, body := range map[string]string{
		"agent claim star":     `{"contextKind":"workspace","contextId":"x","claims":{"agent":"*"}}`,
		"expiresIn zero":       `{"contextKind":"workspace","contextId":"x","expiresIn":0}`,
		"expiresIn too long":   `{"contextKind":"workspace","contextId":"x","expiresIn":86401}`,
		"bad project-agent id": `{"contextKind":"project-agent","contextId":"Not Valid"}`,
		"bad contextKind":      `{"contextKind":"9x","contextId":"x"}`,
		"no contextId":         `{"contextKind":"workspace"}`,
		"malformed":            `{"contextKind":`,
		"bad git ref":          `{"contextKind":"ci-run","contextId":"x","gitRefs":["refs/tags/v1"]}`,
	} {
		admExpect(t, name, e.do(http.MethodPost, "/idp/api/tokens", body, admAuth(e.sysBasic())), http.StatusBadRequest, "invalid_request")
	}
	admExpect(t, "no credentials", e.do(http.MethodPost, "/idp/api/tokens", `{"contextKind":"workspace","contextId":"x"}`), http.StatusUnauthorized, "invalid_client")
}
