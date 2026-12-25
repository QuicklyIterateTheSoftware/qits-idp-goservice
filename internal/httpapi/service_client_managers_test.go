package httpapi_test

import (
	"net/http"
	"strings"
	"testing"
)

// A service that somebody controls may not take over another one (qits-5325).
func TestOnlyManagersChangeServiceClients(t *testing.T) {
	const clients, gc = "/idp/api/service-clients", "/idp/api/gc/service-clients"
	const claimed = `{"dryRun":true,"claims":[{"clientId":"dev-qits-deployments-goservice"}]}`
	e, log := failedReadStart(t)
	auth := map[string]string{}
	for _, id := range []string{"dev-qits-deployments-goservice", "dev-qits-bootstrap", "dev-qits-orchestrator-goservice", "dev-qits-landing"} {
		auth[id] = admBasic(id, e.createServiceClient(id))
	}
	writes := []struct{ method, path, body, asked string }{
		{http.MethodPost, clients, `{"clientId":"dev-new"}`, "dev-new"},
		{http.MethodPost, clients + "/dev-qits-deployments-goservice/secret", "", "dev-qits-deployments-goservice"},
		{http.MethodPost, clients + "/dev-qits-landing/secret", "", "dev-qits-landing"}, // its own, too
		{http.MethodDelete, clients + "/dev-qits-deployments-goservice", "", "dev-qits-deployments-goservice"},
	}
	refused := func(caller, method, path, body, asked string) {
		t.Helper()
		log.take()
		admExpect(t, caller+" "+method+" "+path, e.do(method, path, body, admAuth(auth[caller])), http.StatusForbidden, "access_denied")
		if line := log.take(); !strings.Contains(line, "level=WARN") || !strings.Contains(line, "caller="+caller+" ") || !strings.Contains(line, "asked_client="+asked+" ") {
			t.Errorf("%s %s logs %q", method, path, line)
		}
	}

	for _, caller := range []string{"dev-qits-landing", "dev-qits-orchestrator-goservice"} {
		for _, w := range writes {
			refused(caller, w.method, w.path, w.body, w.asked)
		}
	}
	for _, caller := range []string{"dev-qits-landing", "dev-qits-deployments-goservice", "dev-qits-bootstrap"} {
		refused(caller, http.MethodPost, gc, claimed, `""`)
	}
	if e.serviceClientExists("dev-new") || !e.serviceClientExists("dev-qits-deployments-goservice") {
		t.Fatal("a refused request changed a service client")
	}

	// Without a setting the deployer and the bootstrap manage, and the orchestrator cleans up.
	for _, caller := range []string{"dev-qits-deployments-goservice", "dev-qits-bootstrap"} {
		a := admAuth(auth[caller])
		admExpect(t, caller+" creates", e.do(http.MethodPost, clients, `{"clientId":"dev-new"}`, a), http.StatusCreated)
		admExpect(t, caller+" rotates", e.do(http.MethodPost, clients+"/dev-new/secret", "", a), http.StatusOK)
		admExpect(t, caller+" deletes", e.do(http.MethodDelete, clients+"/dev-new", "", a), http.StatusNoContent)
	}
	admExpect(t, "the orchestrator collects", e.do(http.MethodPost, gc, claimed, admAuth(auth["dev-qits-orchestrator-goservice"])), http.StatusOK)
}
