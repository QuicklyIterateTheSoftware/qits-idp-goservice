package httpapi_test

import (
	"net/http"
	"testing"

	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
)

func TestServiceProjectOfAServiceClient(t *testing.T) {
	e := admStart(t)
	registrar := admBasic("dev-qits-deployments-goservice", e.createServiceClient("dev-qits-deployments-goservice"))
	secret := e.createServiceClient("dev-nodes-control")
	const path, body = "/idp/api/service-clients/dev-nodes-control", `{"project":"nodes"}`
	put := func(body string, opts ...admOpt) admResp {
		return e.do(http.MethodPut, path+"/service-project", body, opts...)
	}
	claim := func() any { return admClaims(t, e.mustClientToken("dev-nodes-control", secret))["service_project"] }

	// Every other client is refused, one with qits:system and the client itself included.
	dynID, dynSecret := e.mustCommissionClient("workspace", "w")
	for name, auth := range map[string]string{
		"another service client": e.sysBasic(),
		"the client itself":      admBasic("dev-nodes-control", secret),
		"a commissioned client":  admBasic(dynID, dynSecret),
	} {
		admExpect(t, name, put(body, admAuth(auth)), http.StatusForbidden, "access_denied")
	}
	admExpect(t, "nobody", put(body), http.StatusUnauthorized)
	admExpect(t, "the registrar's bearer", put(body, admBearer(e.signed("dev-qits-deployments-goservice", []string{idpcrypto.RoleSystem}, nil))), http.StatusUnauthorized)
	if _, has := e.do(http.MethodGet, path, "", admAuth(registrar)).obj()["serviceProject"]; has || claim() != nil {
		t.Fatalf("after the refusals: %v, claim %v", has, claim())
	}

	for range 2 {
		r := put(body, admAuth(registrar))
		admExpect(t, "state", r, http.StatusOK)
		if r.str("clientId") != "dev-nodes-control" || r.str("serviceProject") != "nodes" {
			t.Errorf("state answers %s", r.raw)
		}
	}
	if got := e.do(http.MethodGet, path, "", admAuth(e.sysBasic())).str("serviceProject"); got != "nodes" {
		t.Errorf("get shows %q", got)
	}
	for name, bad := range map[string]string{
		"no body": "", "no JSON": "{", "null": "null", "no project": "{}", "every project": `{"project":"*"}`, "no text": `{"project":7}`,
		"an id": `{"project":"5ca0e7e9-7dd8-4128-bbdd-58aa40d9b397"}`,
	} {
		admExpect(t, name, put(bad, admAuth(registrar)), http.StatusBadRequest, "invalid_request")
	}
	admExpect(t, "an unknown client", e.do(http.MethodPut, "/idp/api/service-clients/dev-none/service-project", body, admAuth(registrar)), http.StatusNotFound, "not_found")
	if claim() != "nodes" {
		t.Errorf("after the refusals the token names %v", claim())
	}
}
