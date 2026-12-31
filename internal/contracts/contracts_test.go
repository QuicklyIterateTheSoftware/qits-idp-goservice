// Package contracts_test holds qits-idp-goservice to every platform contract check:
//   - TestOpenAPI: docs/openapi.yml against registered routes
//   - TestRoles: the callers docs/openapi.yml names against this service
//   - TestGoldenMasters: golden-masters/ replayed against this service
//   - TestGoldenEvents: the events those requests publish, recorded beside the answers
//   - TestConsumerPacts: every deployed consumer pact against qits-idp-service
//   - TestOwnPacts: pacts/ for qits-certificates-service, qits-events-service and
//     nodes-control-goservice, the calls and the events the listeners read
//   - TestEveryCallHasAPact: call guard ensuring no unpacted outbound HTTP call
//   - TestEntityDiagram & TestEntityExposure: docs/database/ and docs/entities.json
package contracts_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/pact-foundation/pact-go/v2/models"
	"github.com/pact-foundation/pact-go/v2/provider"

	certificatesgoldenmasters "qits.wohlben.eu/qits-certificates-golden-masters"
	eventsgoldenmasters "qits.wohlben.eu/qits-events-golden-masters"
	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-idp-goservice/internal/certificate"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/contracts"
	"qits.wohlben.eu/qits-integrations-golib/tlscert"
	"qits.wohlben.eu/qits-integrations-golib/trust"
)

func TestMain(m *testing.M) {
	contracts.RoleFindingsFail = true
	testkit.Main(m)
}

func start(t *testing.T) (*testkit.Env, *states) {
	env := testkit.Start(t, testkit.Options{
		Adopt:                    adoptedClients(),
		PublicEndpointRegistrars: []string{stateCaller},
		ServiceProjectRegistrars: []string{stateCaller},
		ServiceClientManagers:    []string{stateCaller},
		RegisterTokenMinters:     []string{stateCaller},
		ServiceClientCollectors:  []string{stateCaller},
	})
	// The caller of the states stands for qits-workspaces too, which commissions admin agents (qits-5597).
	_, err := env.Pool.Exec(t.Context(), "UPDATE idp_service_client SET commissions_admin_agents = true WHERE client_id = $1", stateCaller)
	if err == nil {
		err = env.ServiceClients.Reload(t.Context())
	}
	if err != nil {
		t.Fatalf("let %s commission admin agents: %v", stateCaller, err)
	}
	doorSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(doorSrv.Close)
	return env, newStates(t, env, doorSrv.URL)
}

func TestOpenAPI(t *testing.T) {
	env, _ := start(t)
	contracts.CheckOpenAPI(t, contracts.OpenAPIOptions{
		Register: func(m contracts.Mux) {
			env.Handler.RegisterDocumented(m)
			// The web pages, which httpapi.Handler.Build adds.
			m.Handle("/idp/", http.NotFoundHandler())
		},
	})
}

func TestConsumerPacts(t *testing.T) {
	env, s := start(t)
	handlers := models.StateHandlers{}
	for name, fn := range s.pactHandlers() {
		fn := fn
		handlers[name] = func(setUp bool, ps models.ProviderState) (models.ProviderStateResponse, error) {
			if !setUp {
				return nil, nil
			}
			s.t = t // an event's replay leaves its own, finished one
			params := fn(ps.Parameters)
			resp := make(models.ProviderStateResponse, len(params))
			for k, v := range params {
				resp[k] = v
			}
			return resp, nil
		}
	}
	contracts.Verify(t, contracts.Options{
		Golden: golden(env, s),
		Request: provider.VerifyRequest{
			ProviderBaseURL: env.URL,
			StateHandlers:   handlers,
			RequestFilter: func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					next.ServeHTTP(w, r)
				})
			},
		},
	})
}

func ownPacts(t *testing.T) []contracts.ConsumerPact {
	return contracts.Merge(t,
		contracts.CertificatesPact(t, certificatesgoldenmasters.FS, contracts.CertificatesCalls{
			Fetch:         tlscert.PactFetch,
			IssueWorkload: trust.PactIssueWorkload,
		}),
		contracts.EventsPact(t, eventsgoldenmasters.FS, contracts.EventsCalls{
			Publish:  eventstream.PactPublish,
			Body:     eventstream.PactEventBody,
			Newest:   eventstream.PactNewest,
			After:    eventstream.PactAfter,
			PageSize: eventstream.PactPageSize,
			Listeners: []contracts.CatchUpListener{
				{ConsumerID: domain.DeviceRemovedListenerID, Names: []string{domain.DeviceRemovedName}},
				{ConsumerID: certificate.ListenerID, Names: certificate.Events},
			},
		}),
		certificateEventsPact(t),
		nodesPact(t),
		deviceRemovedPact(t),
		artifactsPact(t),
	)
}

func TestOwnPacts(t *testing.T) {
	for _, p := range ownPacts(t) {
		p.Run(t)
	}
}

func TestEveryCallHasAPact(t *testing.T) {
	contracts.Guard(t, contracts.GuardOptions{
		Pacts: ownPacts(t),
		Excluded: map[string]string{
			"internal/httpapi.AnonymousSurfaceCheck": "Self loopback readiness probe (GET 127.0.0.1/idp/.well-known/openid-configuration and /idp/jwks), not an outbound call to another service",
			"internal/connect.Door.await":            "HEAD of this service's own page at its public address, through the public ingress",
		},
	})
}
