package httpapi_test

import (
	"bytes"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
)

const commissionerField = "commissionsAdminAgents"

// Criterion 4 of qits-5597: no door writes the field, whoever asks and whatever the body says.
func TestNoServiceMakesItselfACommissionerOfAdminAgents(t *testing.T) {
	e := admStart(t)
	const self = "dev-qits-deployments-goservice" // it may do the most: manager and registrar
	secret := e.createServiceClient(self)
	by := admAuth(admBasic(self, secret))
	const claim = `"commissionsAdminAgents":true,"commissions_admin_agents":true,"roles":["qits:admin-agent-commissioner"]`

	e.do(http.MethodPost, "/idp/api/service-clients", `{"clientId":"dev-qits-other",`+claim+`}`, by)
	if !e.serviceClientExists("dev-qits-other") {
		admExpect(t, "create", e.do(http.MethodPost, "/idp/api/service-clients", `{"clientId":"dev-qits-other"}`, by), http.StatusCreated)
	}
	for _, id := range []string{self, "dev-qits-other"} {
		path := "/idp/api/service-clients/" + id
		e.do(http.MethodPut, path+"/service-project", `{"project":"qits",`+claim+`}`, by)
		e.do(http.MethodPut, path+"/public-endpoints", `{`+claim+`}`, by)
		for _, method := range []string{http.MethodPut, http.MethodPatch, http.MethodPost} {
			e.do(method, path, `{`+claim+`}`, by)
		}
		r := e.do(http.MethodGet, path, "", by)
		admExpect(t, id, r, http.StatusOK)
		if v, has := r.obj()[commissionerField]; has {
			t.Errorf("%s has the field: %v", id, v)
		}
	}
	rotated := e.do(http.MethodPost, "/idp/api/service-clients/"+self+"/secret", `{`+claim+`}`, by)
	admExpect(t, "rotate", rotated, http.StatusOK)
	if roles := admStrings(admClaims(t, e.mustClientToken(self, rotated.str("secret")))["groups"]); admContains(roles, idpcrypto.RoleAdminAgentCommissioner) {
		t.Errorf("the deployer has %v", roles)
	}
}

func TestTheClientOfQitsWorkspacesShowsThatItCommissionsAdminAgents(t *testing.T) {
	e := admStart(t)
	_ = e.workspaces()
	id := e.Cfg.AgentCommissionerClientID()
	if v := e.do(http.MethodGet, "/idp/api/service-clients/"+id, "", admAuth(e.sysBasic())).obj()[commissionerField]; v != true {
		t.Errorf("the view has %v", v)
	}
	var with []string
	for _, c := range e.do(http.MethodGet, "/idp/api/service-clients", "", admAuth(e.sysBasic())).list() {
		if _, has := c[commissionerField]; has {
			with = append(with, c["clientId"].(string))
		}
	}
	if len(with) != 1 || with[0] != id {
		t.Errorf("the list has the field on %v", with)
	}
	if roles := admStrings(admClaims(t, e.mustClientToken(id, e.agentsSecret))["groups"]); !admContains(roles, idpcrypto.RoleAdminAgentCommissioner) {
		t.Errorf("its token has %v", roles)
	}
}

// Until the door asks for the role, a client without it is let in and named in the log.
func TestAnAdminAgentCommissionedWithoutTheRoleIsLogged(t *testing.T) {
	e := admStart(t)
	workspaces := e.workspaces()
	var log bytes.Buffer
	e.Handler.Log = slog.New(slog.NewTextHandler(&log, nil))
	for _, path := range []string{"/idp/api/tokens", "/idp/api/clients"} {
		for name, c := range map[string]struct {
			auth, kind string
			logged     bool
		}{
			"qits-workspaces":           {workspaces, "workspace-admin", false},
			"another service":           {e.sysBasic(), "workspace-admin", true},
			"another service, spaced":   {e.sysBasic(), " workspace-admin ", true},
			"another service's desk":    {e.sysBasic(), "desk-delivery", false},
			"another service, no admin": {e.sysBasic(), "workspace", false},
		} {
			log.Reset()
			r := e.do(http.MethodPost, path, `{"contextKind":"`+c.kind+`","contextId":"x"}`, admAuth(c.auth))
			admExpect(t, name+" at "+path, r, http.StatusCreated)
			if got := strings.Contains(log.String(), "level=WARN") && strings.Contains(log.String(), "caller="+e.sysID); got != c.logged {
				t.Errorf("%s at %s: logged %v, want %v: %s", name, path, got, c.logged, log.String())
			}
		}
	}
}
