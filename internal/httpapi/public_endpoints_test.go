package httpapi_test

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"

	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
)

const pubBody = `{"host":"nodes.public.localhost","issuer":false,"paths":[{"path":"/join","access":"open","cookies":["state"]}]}`

func TestPublicEndpointsOfAServiceClient(t *testing.T) {
	e := admStart(t)
	registrar := admBasic("dev-qits-deployments-goservice", e.createServiceClient("dev-qits-deployments-goservice"))
	secret := e.createServiceClient("dev-nodes-control")
	const path = "/idp/api/service-clients/dev-nodes-control"
	put := func(body string, opts ...admOpt) admResp {
		return e.do(http.MethodPut, path+"/public-endpoints", body, opts...)
	}
	stated := func(r admResp) any { return r.obj()["publicEndpoints"] }
	claim := func() any { return admClaims(t, e.mustClientToken("dev-nodes-control", secret))["public_endpoints"] }
	var want any
	if err := json.Unmarshal([]byte(pubBody), &want); err != nil {
		t.Fatal(err)
	}

	// Who may not: every other client, the client itself, and whoever has no Basic credential.
	dynID, dynSecret := e.mustCommissionClient("workspace", "w")
	for name, auth := range map[string]string{
		"another service client": e.sysBasic(),
		"the client itself":      admBasic("dev-nodes-control", secret),
		"a commissioned client":  admBasic(dynID, dynSecret),
	} {
		admExpect(t, name, put(pubBody, admAuth(auth)), http.StatusForbidden, "access_denied")
	}
	admExpect(t, "nobody", put(pubBody), http.StatusUnauthorized)
	admExpect(t, "a wrong secret", put(pubBody, admAuth(admBasic("dev-qits-deployments-goservice", "wrong"))), http.StatusUnauthorized, "invalid_client")
	admExpect(t, "the registrar's bearer", put(pubBody, admBearer(e.signed("dev-qits-deployments-goservice", []string{idpcrypto.RoleSystem}, nil))), http.StatusUnauthorized)
	if r := e.do(http.MethodGet, path, "", admAuth(registrar)); r.status != http.StatusOK || strings.Contains(string(r.raw), "publicEndpoints") {
		t.Fatalf("after the refusals: %s", r.raw)
	}
	if c := claim(); c != nil {
		t.Fatalf("after the refusals the token states %v", c)
	}

	// Stated, twice with the same outcome, and shown by both reads.
	for range 2 {
		r := put(pubBody, admAuth(registrar))
		admExpect(t, "state", r, http.StatusOK)
		if r.str("clientId") != "dev-nodes-control" || r.str("source") != "database" || !reflect.DeepEqual(stated(r), want) {
			t.Errorf("state answers %s", r.raw)
		}
	}
	if got := stated(e.do(http.MethodGet, path, "", admAuth(e.sysBasic()))); !reflect.DeepEqual(got, want) {
		t.Errorf("get shows %v", got)
	}
	for _, view := range e.do(http.MethodGet, "/idp/api/service-clients", "", admAuth(e.sysBasic())).list() {
		got, has := view["publicEndpoints"]
		if mine := view["clientId"] == "dev-nodes-control"; has != mine || mine && !reflect.DeepEqual(got, want) {
			t.Errorf("list shows %v", view)
		}
	}
	if got := claim(); !reflect.DeepEqual(got, want) {
		t.Errorf("the token states %v", got)
	}

	// What breaks a rule changes nothing.
	one := func(host, path, access string) string {
		return `{"host":"` + host + `","issuer":false,"paths":[{"path":"` + path + `","access":"` + access + `","cookies":[]}]}`
	}
	for name, body := range map[string]string{
		"no body":              "",
		"no JSON":              "{",
		"null":                 "null",
		"a list":               "[]",
		"another domain":       one("nodes.public.example.org", "/join", "open"),
		"no public host":       one("nodes.qits.localhost", "/join", "open"),
		"a reserved path":      one("nodes.public.localhost", "/idp", "open"),
		"a path with a tail /": one("nodes.public.localhost", "/join/", "open"),
		"an unknown access":    one("nodes.public.localhost", "/join", "all"),
		"no access":            `{"host":"nodes.public.localhost","paths":[{"path":"/join"}]}`,
		"a login cookie":       strings.Replace(pubBody, "state", "qits-session", 1),
		"an unknown member":    strings.Replace(pubBody, `"issuer"`, `"isuer"`, 1),
		"a member twice":       strings.Replace(pubBody, `"issuer"`, `"host":"a.public.localhost","issuer"`, 1),
		"an issuer, no paths":  `{"host":"nodes.public.localhost","issuer":true,"paths":[]}`,
		"more than 4 KiB":      strings.Replace(pubBody, ",", ","+strings.Repeat(" ", 4096), 1),
	} {
		admExpect(t, name, put(body, admAuth(registrar)), http.StatusBadRequest, "invalid_request")
	}
	admExpect(t, "an unknown client", e.do(http.MethodPut, "/idp/api/service-clients/dev-none/public-endpoints", pubBody, admAuth(registrar)), http.StatusNotFound, "not_found")
	admExpect(t, "an unknown client cleared", e.do(http.MethodPut, "/idp/api/service-clients/dev-none/public-endpoints", `{}`, admAuth(registrar)), http.StatusNotFound, "not_found")
	if got := claim(); !reflect.DeepEqual(got, want) {
		t.Errorf("after the refusals the token states %v", got)
	}

	for _, body := range []string{`{"host":"nodes.public.localhost","issuer":false,"paths":[]}`, `{}`} {
		admExpect(t, "state again", put(pubBody, admAuth(registrar)), http.StatusOK)
		r := put(body, admAuth(registrar))
		admExpect(t, "clear", r, http.StatusOK)
		if _, has := r.obj()["publicEndpoints"]; has || claim() != nil {
			t.Errorf("%s leaves %s, claim %v", body, r.raw, claim())
		}
	}
}
