package contracts_test

import (
	"slices"
	"testing"

	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-integrations-golib/contracts"
)

// TestRoles holds the callers docs/openapi.yml names to the running service.
//
// CheckRoles sends one kind of credential per role: qits:system is a service
// client by Basic, every other role the bearer of `qits login`. What it cannot
// send (a cookie, a commissioned client by Basic) is in the exceptions, and the
// tests of internal/httpapi and the golden masters cover it.
func TestRoles(t *testing.T) {
	env, s := start(t)
	s.setUp(t, "a published signing key")

	const (
		basicOnly   = "takes only Basic: a bearer is no credential here and answers 401, not 403"
		sessionOnly = "takes only the browser session, a cookie: a bearer is refused"
	)
	exceptions := map[string]string{
		"resume any token":          "takes only the device cookie: a bearer is not read",
		"listClients qits:agent":    "a commissioned client holds this role, by Basic only",
		"listTokens qits:agent":     "a commissioned client holds this role, by Basic only",
		"mintDeviceToken any token": "every person may connect a device of their own; for somebody else it answers 403",
	}
	for _, op := range []string{
		"introspectSession", "commissionClient", "listClients", "replaceClientGitRefs", "decommissionClient",
		"commissionToken", "listTokens", "introspectToken", "replaceTokenGitRefs", "deleteToken",
		"createServiceClient", "rotateServiceClientSecret", "replaceServiceClientPublicEndpoints", "replaceServiceClientProject", "deleteServiceClient",
	} {
		exceptions[op+" any token"] = basicOnly
	}
	for _, op := range []string{
		"logout", "setPassword", "listPasskeys", "deletePasskey",
		"listDevices", "revokeDevice", "listWorkstations", "revokeWorkstation",
	} {
		exceptions[op+" any token"] = sessionOnly
	}

	contracts.CheckRoles(t, contracts.RolesOptions{
		Golden: contracts.GoldenOptions{BaseURL: env.URL, Setup: s.setUp},
		Authorization: func(t *testing.T, roles ...string) string {
			s.t = t
			if slices.Equal(roles, []string{idpcrypto.RoleSystem}) {
				return callerAuth()
			}
			// qits:admin counts only for a person who holds it.
			person := s.person(slices.Contains(roles, idpcrypto.RoleAdmin))
			token, err := env.Tokens.ForPublicClient(env.Cfg.CLIClient, person.UserID, roles)
			if err != nil {
				t.Fatalf("mint a person's bearer: %v", err)
			}
			return "Bearer " + token.AccessToken
		},
		Exceptions: exceptions,
	})
}

// setUp brings the service into one state of the golden masters.
func (s *states) setUp(t *testing.T, state string) map[string]any {
	t.Helper()
	s.t = t
	fn, ok := s.all()[state]
	if !ok {
		t.Fatalf("no provider state %q", state)
	}
	params := map[string]any{}
	for k, v := range fn(nil).params {
		params[k] = v
	}
	return params
}
