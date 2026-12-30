// Package testkit runs qits-idp-goservice against pgtest's embedded Postgres for tests.
package testkit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-idp-goservice/internal/config"
	"qits.wohlben.eu/qits-idp-goservice/internal/connect"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/httpapi"
	"qits.wohlben.eu/qits-idp-goservice/internal/webauthn"
	"qits.wohlben.eu/qits-idp-goservice/migrations"
	"qits.wohlben.eu/qits-integrations-golib/db"
	"qits.wohlben.eu/qits-integrations-golib/health"
	"qits.wohlben.eu/qits-integrations-golib/pgtest"
)

// Main starts pgtest's embedded Postgres for the test binary.
func Main(m *testing.M) {
	os.Exit(pgtest.Run(m))
}

// Options customizes a test environment.
type Options struct {
	Domain string
	Adopt  map[string]string
	// PublicEndpointRegistrars are additional to the platform's default one.
	PublicEndpointRegistrars []string
	// ServiceProjectRegistrars are too.
	ServiceProjectRegistrars []string
	// ServiceClientManagers, RegisterTokenMinters and ServiceClientCollectors are too.
	ServiceClientManagers   []string
	RegisterTokenMinters    []string
	ServiceClientCollectors []string
	// PublicOrigin is the public host of the links; none by default. The door does not run.
	PublicOrigin string
	// Downloads is the optional onboarding file downloader (qits-artifacts client or fake).
	Downloads connect.Downloader
}

func idSet(more []string, platform ...string) map[string]bool {
	set := map[string]bool{}
	for _, id := range append(platform, more...) {
		set[id] = true
	}
	return set
}

// FakePublisher records UserDeleted events published during tests.
type FakePublisher struct {
	mu     sync.Mutex
	Events []eventstream.Event
}

func (f *FakePublisher) Publish(_ context.Context, ev eventstream.Event) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Events = append(f.Events, ev)
	return "00000000-0000-4000-8000-000000000001", nil
}

// Take returns the events published since the last Take and forgets them.
func (f *FakePublisher) Take() []eventstream.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	taken := f.Events
	f.Events = nil
	return taken
}

// Env is a fully wired in-process qits-idp-goservice backed by a private Postgres schema.
type Env struct {
	Pool               *db.Pool
	Cfg                config.Config
	Keys               *domain.SigningKeys
	ServiceClients     *domain.ServiceClients
	DynamicClients     *domain.DynamicClients
	Clients            *domain.ClientRegistry
	CommissionedTokens *domain.CommissionedTokens
	Tokens             *domain.TokenService
	Users              *domain.Users
	RegisterTokens     *domain.RegisterTokens
	Registrations      *domain.Registrations
	Sessions           *domain.Sessions
	Devices            *domain.Devices
	Workstations       *domain.WorkstationCredentials
	WebAuthn           *webauthn.Service
	Network            *FakeNetwork
	Publisher          *FakePublisher
	Handler            *httpapi.Handler
	Server             *httptest.Server
	URL                string
}

// Database creates an isolated schema in pgtest's embedded Postgres and runs migrations.Apply.
func Database(t testing.TB) *db.Pool {
	t.Helper()
	dsn := pgtest.DSN(t)
	ctx := context.Background()
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	schema := "t_" + hex.EncodeToString(b)

	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "create schema "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), "drop schema "+schema+" cascade")
		admin.Close()
	})

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	raw, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	pool := &db.Pool{Pool: raw}
	t.Cleanup(pool.Close)
	if _, err := migrations.Apply(ctx, pool); err != nil {
		t.Fatalf("apply migrations: %v", err)
	}
	return pool
}

// Start creates a fresh database and HTTP test server wired identically to main.go.
func Start(t testing.TB, opts Options) *Env {
	t.Helper()
	pool := Database(t)
	ctx := context.Background()

	dom := opts.Domain
	if dom == "" {
		dom = "localhost"
	}
	endpointBase := "http://dev-qits-idp:8080/idp"
	if dom != "localhost" {
		endpointBase = "https://idp.qits." + dom + "/idp"
	}

	var adoptIDs []string
	adoptSecrets := map[string]string{}
	for id, sec := range opts.Adopt {
		adoptIDs = append(adoptIDs, id)
		adoptSecrets[id] = sec
	}

	registrars := idSet(opts.PublicEndpointRegistrars, "dev-qits-deployments-goservice")

	cfg := config.Config{
		PublicEndpointRegistrars: registrars,
		ServiceProjectRegistrars: idSet(opts.ServiceProjectRegistrars, "dev-qits-deployments-goservice"),
		ServiceClientManagers:    idSet(opts.ServiceClientManagers, "dev-qits-deployments-goservice", "dev-qits-bootstrap"),
		RegisterTokenMinters:     idSet(opts.RegisterTokenMinters, "dev-qits-bootstrap"),
		ServiceClientCollectors:  idSet(opts.ServiceClientCollectors, "dev-qits-orchestrator-goservice"),
		Environment:              "dev",
		Domain:                   dom,
		Issuer:                   "https://idp.qits." + dom,
		EndpointBase:             endpointBase,
		SigningKeyBits:           2048,
		TokenTTL:                 3600 * time.Second,
		TokenIntrospectionJWTTTL: 300 * time.Second,
		TokenMaxExpiresInSeconds: 86400,
		TokenExchangeActors: map[string]bool{
			"dev-qits-egress-goservice": true,
			"dev-qits-egress":           true,
		},
		TokenExchangeTTL:  300 * time.Second,
		RefreshTokenTTL:   720 * time.Hour,
		SessionTTL:        12 * time.Hour,
		DeviceIdleTTL:     720 * time.Hour,
		DeviceAbsoluteTTL: 2160 * time.Hour,
		DeviceReuseGrace:  30 * time.Second,
		WorkstationClient: config.PublicClient{
			ID:             "qits-git-workstation",
			Kind:           config.PublicClientWorkstation,
			CodeTTL:        2 * time.Minute,
			AccessTokenTTL: 900 * time.Second,
		},
		CLIClient: config.PublicClient{
			ID:             "qits-cli",
			Kind:           config.PublicClientCLI,
			CodeTTL:        5 * time.Minute,
			AccessTokenTTL: 900 * time.Second,
		},
		DevSPAClient: config.PublicClient{
			ID:             "qits-landing-dev",
			Kind:           config.PublicClientDevSPA,
			CodeTTL:        2 * time.Minute,
			AccessTokenTTL: 900 * time.Second,
		},
		SPAClient: config.PublicClient{
			ID:             "qits-spa",
			Kind:           config.PublicClientSPA,
			CodeTTL:        2 * time.Minute,
			AccessTokenTTL: 900 * time.Second,
		},
		AndroidClient: config.PublicClient{
			ID:             "qits-android",
			Kind:           config.PublicClientAndroid,
			CodeTTL:        5 * time.Minute,
			AccessTokenTTL: 900 * time.Second,
		},
		WebAuthnRPName:      "qits platform",
		ChallengeCookieName: "_quarkus_webauthn_challenge",
		AdoptClientIDs:      adoptIDs,
		AdoptSecrets:        adoptSecrets,
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	keys := domain.NewSigningKeys(pool, cfg, log)
	if err := keys.EnsureLoaded(ctx); err != nil {
		t.Fatalf("ensure keys: %v", err)
	}
	svcClients := domain.NewServiceClients(pool, cfg, log)
	if err := svcClients.Start(ctx); err != nil {
		t.Fatalf("start service clients: %v", err)
	}
	dynClients := domain.NewDynamicClients(pool)
	clients := &domain.ClientRegistry{Service: svcClients, Dynamic: dynClients}
	commTokens := domain.NewCommissionedTokens(pool, cfg)
	tokenSvc := domain.NewTokenService(keys, svcClients, cfg)
	pub := &FakePublisher{}
	users := domain.NewUsers(pool, pub, log)
	regTokens := domain.NewRegisterTokens(pool)
	regs := domain.NewRegistrations(pool, cfg.SessionTTL)
	sessions := domain.NewSessions(pool, users, cfg.SessionTTL)
	devices := domain.NewDevices(pool, users, cfg, log)
	workstations := domain.NewWorkstationCredentials(pool, cfg, users, tokenSvc)
	wa, err := webauthn.New(cfg.Domain, cfg.WebAuthnRPName, cfg.CanonicalOrigin(), cfg.ChallengeCookieName, "test-webauthn-key")
	if err != nil {
		t.Fatalf("init webauthn: %v", err)
	}

	var probes health.Registry
	probes.AddReadiness("database", pool.Ping)

	var srvURL string
	probes.AddReadiness("idp anonymous surface", httpapi.AnonymousSurfaceCheck(func() string {
		return srvURL
	}))

	network := &FakeNetwork{}
	_, private := connect.Sites(regTokens, network, cfg.CanonicalOrigin(), opts.Downloads, log)

	h := &httpapi.Handler{
		Cfg:                cfg,
		Keys:               keys,
		ServiceClients:     svcClients,
		DynamicClients:     dynClients,
		Clients:            clients,
		CommissionedTokens: commTokens,
		Tokens:             tokenSvc,
		Users:              users,
		RegisterTokens:     regTokens,
		Registrations:      regs,
		Sessions:           sessions,
		Devices:            devices,
		Workstations:       workstations,
		WebAuthn:           wa,
		Join:               private,
		Artifacts:          opts.Downloads,
		Door:               &connect.Door{Tokens: regTokens, PublicOrigin: opts.PublicOrigin, Log: log},
		Probes:             &probes,
		Log:                log,
	}

	srv := httptest.NewServer(h.Build())
	srvURL = srv.URL
	t.Cleanup(srv.Close)

	return &Env{
		Pool:               pool,
		Cfg:                cfg,
		Keys:               keys,
		ServiceClients:     svcClients,
		DynamicClients:     dynClients,
		Clients:            clients,
		CommissionedTokens: commTokens,
		Tokens:             tokenSvc,
		Users:              users,
		RegisterTokens:     regTokens,
		Registrations:      regs,
		Sessions:           sessions,
		Devices:            devices,
		Workstations:       workstations,
		WebAuthn:           wa,
		Network:            network,
		Publisher:          pub,
		Handler:            h,
		Server:             srv,
		URL:                srv.URL,
	}
}
