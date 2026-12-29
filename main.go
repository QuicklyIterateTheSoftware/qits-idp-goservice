// Command qits-idp-goservice is the platform identity provider in Go,
// replacing native Quarkus qits-idp-service (qits-3710).
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel"

	"qits.wohlben.eu/qits-eventstream-golib"
	internalcert "qits.wohlben.eu/qits-idp-goservice/internal/certificate"
	"qits.wohlben.eu/qits-idp-goservice/internal/config"
	"qits.wohlben.eu/qits-idp-goservice/internal/connect"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/httpapi"
	"qits.wohlben.eu/qits-idp-goservice/internal/webauthn"
	"qits.wohlben.eu/qits-idp-goservice/migrations"
	"qits.wohlben.eu/qits-integrations-golib/db"
	"qits.wohlben.eu/qits-integrations-golib/health"
	"qits.wohlben.eu/qits-integrations-golib/httpx"
	"qits.wohlben.eu/qits-integrations-golib/telemetry"
	"qits.wohlben.eu/qits-integrations-golib/tlscert"
	"qits.wohlben.eu/qits-integrations-golib/tlsserve"
	"qits.wohlben.eu/qits-integrations-golib/trust"
)

const Publisher = "qits-idp-goservice"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	if len(os.Args) > 1 {
		code := command(ctx, os.Args[1:], os.Stdout, os.Stderr)
		stop()
		os.Exit(code)
	}
	err := run(ctx, nil)
	stop()
	if err != nil {
		fmt.Fprintf(os.Stderr, "qits-idp-goservice stopped: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, listening func(plain, secure net.Addr)) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	return serve(ctx, cfg, os.Stderr, listening)
}

// serve runs the service with cfg, logging to stderr, until ctx ends.
func serve(ctx context.Context, cfg config.Config, stderr io.Writer, listening func(plain, secure net.Addr)) (err error) {
	// Open and migrate primary IDP database first so SigningKeys can mint our own in-process JWTs.
	pool, err := db.OpenFromEnv(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	pool.Patience = cfg.DBRetryDeadline
	if _, err := migrations.Apply(ctx, pool); err != nil {
		return fmt.Errorf("apply idp migrations: %w", err)
	}

	bootLog := newLogger(Publisher, false, stderr)
	keys := domain.NewSigningKeys(pool, cfg, bootLog)
	if err := keys.EnsureLoaded(ctx); err != nil {
		return fmt.Errorf("load signing keys: %w", err)
	}
	serviceClients := domain.NewServiceClients(pool, cfg, bootLog)
	if err := serviceClients.Start(ctx); err != nil {
		return fmt.Errorf("start service clients: %w", err)
	}
	tokenSvc := domain.NewTokenService(keys, serviceClients, cfg)

	// In-process TokenSource avoids loopback HTTP calls and satisfies contracts.Guard with no self-pact.
	selfClientID := cfg.SelfClientID
	if selfClientID == "" {
		selfClientID = cfg.Environment + "-qits-idp-goservice"
	}
	selfTokens := domain.NewSelfTokenSource(tokenSvc, selfClientID)

	// Without an idp client id (a start by hand) no telemetry is exported: the
	// platform refuses a token for the made-up one.
	shutdown, exporting := func(context.Context) error { return nil }, false
	if cfg.SelfClientID != "" {
		stop, err := telemetry.Setup(ctx, telemetry.Options{Tokens: selfTokens})
		switch {
		case errors.Is(err, telemetry.ErrNoEndpoint):
		case err != nil:
			return err
		default:
			shutdown, exporting = stop, true
		}
	}
	defer shutdown(context.Background())

	log := newLogger(Publisher, exporting, stderr)
	slog.SetDefault(log)
	if cfg.SelfClientID == "" {
		log.Warn("no idp client id, so no telemetry is exported")
	}
	defer func() {
		if err != nil {
			log.Error("qits-idp-goservice stopped", "error", err)
		}
	}()
	serviceClients.LogAdminAgentsOfOthers(ctx, log)

	networkAccess := connect.NewNetworkAccess(cfg.NetworkAccessURL, selfTokens)
	nodes := connect.NewNodes(cfg.NodesURL, selfTokens, domain.NewNodesMemory(pool), networkAccess, log)
	follower := connect.NewFollower(nodes, log) // of the listener of PeerRevoked; it gets its Sessions below

	// The holder exists before the bus so its durable listener can be on it.
	certificate, err := certificateFromEnv(cfg, selfTokens)
	if err != nil {
		return fmt.Errorf("init tls certificate holder: %w", err)
	}

	// Optional eventstream: the outbox for UserDeleted, the durable listener
	// for qits-network-access' PeerRevoked and the one for the nodes'
	// DeviceRemoved, which end the qits-android sessions bound to the
	// device, and, with a certificate holder, the
	// durable listener for qits-certificates' CertificateIssued and
	// CertificateExpiring, which fetches a new certificate without a restart.
	var (
		esPool       *db.Pool
		bus          *eventstream.Bus
		bgWG         sync.WaitGroup
		workstations *domain.WorkstationCredentials // set below, before the bus runs
	)
	bgCtx, bgCancel := context.WithCancel(ctx)
	defer func() {
		bgCancel()
		bgWG.Wait()
	}()

	if cfg.EventstreamEnabled && strings.TrimSpace(os.Getenv("QITS_RESOURCE_EVENTSTREAM_URL")) != "" {
		esCfg, err := db.ConfigFromPrefix("QITS_RESOURCE_EVENTSTREAM")
		if err != nil {
			return fmt.Errorf("eventstream db config: %w", err)
		}
		esPool, err = db.Open(ctx, esCfg)
		if err != nil {
			return fmt.Errorf("open eventstream db: %w", err)
		}
		defer esPool.Close()
		esPool.Patience = cfg.DBRetryDeadline
		if _, err := db.Migrate(ctx, esPool, eventstream.Migrations, db.MigrateOptions{}); err != nil {
			return fmt.Errorf("apply eventstream migrations: %w", err)
		}
		listeners := []eventstream.Listener{
			domain.PeerRevokedListener(follower.PeerEnded, log),
			domain.DeviceRemovedListener(func(ctx context.Context, id uuid.UUID, owner string) ([]domain.RevokedFamily, error) {
				return workstations.RevokeByDevice(ctx, id, owner)
			}, log),
		}
		if certificate != nil {
			listeners = append(listeners, internalcert.Listener(certificate))
		}
		bus, err = eventstream.New(eventstream.Options{
			Tokens:        selfTokens,
			Client:        httpx.NewClient(nil),
			DB:            esPool,
			Publisher:     Publisher,
			Causation:     func(ctx context.Context) string { return httpx.From(ctx).CausationID },
			WithCausation: httpx.WithCausation,
			OnBehalfOf:    func(ctx context.Context) string { return httpx.From(ctx).OnBehalfOf },
			OriginTraceID: func(ctx context.Context) string { return httpx.From(ctx).OriginTraceID },
			Logger:        log,
			Listeners:     listeners,
		})
		if err != nil {
			return fmt.Errorf("init eventstream bus: %w", err)
		}
	}

	var publisher domain.EventPublisher
	if bus != nil {
		publisher = bus
	}

	dynamicClients := domain.NewDynamicClients(pool)
	clients := &domain.ClientRegistry{Service: serviceClients, Dynamic: dynamicClients}
	commissionedTokens := domain.NewCommissionedTokens(pool, cfg)
	users := domain.NewUsers(pool, publisher, log)
	registerTokens := domain.NewRegisterTokens(pool)
	registrations := domain.NewRegistrations(pool, cfg.SessionTTL)
	sessions := domain.NewSessions(pool, users, cfg.SessionTTL)
	devices := domain.NewDevices(pool, users, cfg, log)
	workstations = domain.NewWorkstationCredentials(pool, cfg, users, tokenSvc)
	follower.Sessions = workstations

	if bus != nil {
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			bus.Run(bgCtx)
		}()
	}

	wa, err := webauthn.New(cfg.Domain, cfg.WebAuthnRPName, cfg.CanonicalOrigin(), cfg.ChallengeCookieName, cfg.WebAuthnChallengeKey)
	if err != nil {
		return fmt.Errorf("init webauthn: %w", err)
	}

	// Connecting devices (qits-5479). Nothing waits for it, and no fault of it stops the sign-in. The
	// door and the sweeper start once the listeners are there.
	network := connect.Both(networkAccess, nodes, log)
	public, private := connect.Sites(registerTokens, network, cfg.CanonicalOrigin(), cfg.PublicOrigin, log)
	door := &connect.Door{
		Tokens:       registerTokens,
		Handler:      public.Public(),
		Workload:     &trust.Workload{URL: trust.WorkloadURL(), Tokens: selfTokens},
		PublicOrigin: cfg.PublicOrigin,
		Log:          log,
	}
	if err := door.RegisterGauge(otel.Meter("qits-idp-goservice/connect")); err != nil {
		log.Warn("no alarm for a public path that stays open: its gauge could not be registered", "error", err)
	}
	if err := follower.RegisterGauge(otel.Meter("qits-idp-goservice/connect")); err != nil {
		log.Warn("no alarm for a removed device that stays at the nodes: its gauge could not be registered", "error", err)
	}
	sweeper := &connect.Sweeper{Tokens: registerTokens, Network: network, Log: log}
	mover := &connect.Mover{Sessions: workstations, Old: networkAccess, Nodes: nodes, Log: log, Now: time.Now}
	serverWatch := &connect.ServerWatch{Tokens: registerTokens, Log: log}

	var plainBase atomic.Value
	plainBase.Store("")

	var probes health.Registry
	probes.AddReadiness("database", pool.Ping)
	probes.AddReadiness("idp anonymous surface", httpapi.AnonymousSurfaceCheck(func() string {
		v, _ := plainBase.Load().(string)
		return v
	}))

	var wellProbes health.Registry
	if certificate != nil {
		// Certificate status is wellness-only for qits-idp (any-deployer-pair=true)
		// so bootstrap/start never deadlocks waiting on qits-certificates.
		wellProbes.AddReadiness("public-certificate-held", func(context.Context) error {
			if !certificate.Ready() {
				return errors.New("no public certificate yet")
			}
			return nil
		})
	}

	h := &httpapi.Handler{
		Cfg:                cfg,
		Keys:               keys,
		ServiceClients:     serviceClients,
		DynamicClients:     dynamicClients,
		Clients:            clients,
		CommissionedTokens: commissionedTokens,
		Tokens:             tokenSvc,
		Users:              users,
		RegisterTokens:     registerTokens,
		Registrations:      registrations,
		Sessions:           sessions,
		Devices:            devices,
		Workstations:       workstations,
		WebAuthn:           wa,
		Join:               private,
		Door:               door,
		Probes:             &probes,
		WellProbes:         &wellProbes,
		Log:                log,
	}

	plain, err := net.Listen("tcp", cfg.PlainAddr)
	if err != nil {
		return err
	}
	if tcpAddr, ok := plain.Addr().(*net.TCPAddr); ok {
		plainBase.Store(fmt.Sprintf("http://127.0.0.1:%d", tcpAddr.Port))
	} else {
		plainBase.Store("http://" + plain.Addr().String())
	}

	opts := tlsserve.Options{
		PlainListener: plain,
		Log:           log,
		Linger:        15 * time.Second,
		ShutdownDelay: -1,
	}
	var secure net.Addr
	if certificate != nil {
		tl, err := net.Listen("tcp", cfg.TLSAddr)
		if err != nil {
			plain.Close()
			return err
		}
		opts.Source = certificate
		opts.TLSListener = tl
		opts.ShutdownDelay = cfg.ShutdownDelay
		secure = tl.Addr()
	}

	// They end with ctx, as the listeners do, so both drain at the same time.
	bgWG.Go(func() { door.Run(bgCtx) })
	bgWG.Go(func() { sweeper.Run(bgCtx) })
	bgWG.Go(func() { nodes.Watch(bgCtx) })
	bgWG.Go(func() { follower.Run(bgCtx) })
	bgWG.Go(func() { mover.Run(bgCtx) })
	bgWG.Go(func() { serverWatch.Run(bgCtx) })

	log.Info("qits-idp-goservice listening",
		"addr", plain.Addr().String(),
		"tls", secure != nil,
		"issuer", cfg.Issuer,
	)
	if listening != nil {
		listening(plain.Addr(), secure)
	}
	return tlsserve.Serve(ctx, h.Build(), opts)
}

func certificateFromEnv(cfg config.Config, tokens tlscert.TokenSource) (*tlscert.Holder, error) {
	if !cfg.TLSEnabled {
		return nil, nil
	}
	if strings.TrimSpace(os.Getenv(tlscert.EnvCertFile)) == "" && strings.TrimSpace(os.Getenv(tlscert.EnvKeyFile)) == "" {
		return nil, nil
	}
	return tlscert.New(tlscert.Options{Tokens: tokens})
}
