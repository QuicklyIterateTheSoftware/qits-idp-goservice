package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"qits.wohlben.eu/qits-idp-goservice/internal/config"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/db"
	"qits.wohlben.eu/qits-integrations-golib/pgtest"
)

// The root package's only TestMain: logger_test.go shares this package.
func TestMain(m *testing.M) { testkit.Main(m) }

const (
	bootDomain = "wohlben.eu"
	bootHost   = "idp.qits." + bootDomain
	bootOther  = "other." + bootDomain
)

// bootEnvKeys are every variable run reads that a developer's shell or an
// earlier test could have set; each test starts from all of them empty.
var bootEnvKeys = []string{
	"QITS_ENVIRONMENT", "QITS_DOMAIN", "QITS_IDP_ENDPOINT_BASE", "QITS_IDP_SESSION_TTL",
	"QITS_RESOURCE_DB_URL", "QITS_RESOURCE_DB_USERNAME", "QITS_RESOURCE_DB_PASSWORD",
	"QITS_RESOURCE_EVENTSTREAM_URL", "QITS_RESOURCE_EVENTSTREAM_USERNAME", "QITS_RESOURCE_EVENTSTREAM_PASSWORD",
	"QITS_EVENTSTREAM_ENABLED", "QITS_EVENTS_URL", "QITS_EVENTSTREAM_NAME_PREFIX",
	"QITS_TELEMETRY_ENDPOINT", "OTEL_SERVICE_NAME", "OTEL_RESOURCE_ATTRIBUTES",
	"QITS_HTTP_ADDR", "QITS_TLS_ADDR", "QITS_INGRESS_TLS_ENABLED", "QITS_SERVED_HOSTS",
	"QITS_TLS_CERT_FILE", "QITS_TLS_KEY_FILE", "QITS_RESOURCE_CERTIFICATE_SERIAL",
	"QITS_CERTIFICATES_CLIENT_URL", "QITS_CERTIFICATES_CLIENT_ALLOWED_HOSTS", "QITS_TRUST_ANCHORS",
	"QITS_RESOURCE_IDP_CLIENT_ID", "QITS_IDP_CLIENTS", "QITS_IDP_SEED_CLIENT_ID",
	"QITS_PUBLIC_ENDPOINT_HOST", "QITS_PUBLIC_ENDPOINT_PORT", "QITS_NETWORK_ACCESS_URL", "QITS_NODES_URL",
}

// bootEnv clears every variable run reads, points the database at a fresh
// empty schema (run migrates it itself) and binds both ports on loopback.
// It restores slog's default, which run replaces.
func bootEnv(t *testing.T) {
	t.Helper()
	// pgtest reads QITS_DOMAIN / QITS_MAVEN_CENTRAL_URL to fetch its Postgres
	// binaries on a cold cache, so it has to start before the loop below blanks
	// them (qits-4343).
	_ = pgtest.DSN(t)
	for _, k := range bootEnvKeys {
		t.Setenv(k, "")
	}
	t.Setenv("QITS_RESOURCE_DB_URL", bootSchema(t))
	t.Setenv("QITS_HTTP_ADDR", "127.0.0.1:0")
	t.Setenv("QITS_TLS_ADDR", "127.0.0.1:0")
	t.Setenv("QITS_IDP_WEBUI_DIR", t.TempDir())
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })
}

// bootSchema creates an empty schema in pgtest's Postgres and returns a
// QITS_RESOURCE_*_URL that selects it.
func bootSchema(t *testing.T) string {
	t.Helper()
	u, _ := bootSchemaNamed(t)
	return u
}

// bootSchemaNamed is bootSchema, with the schema's name.
func bootSchemaNamed(t *testing.T) (string, string) {
	t.Helper()
	dsn := pgtest.DSN(t)
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	schema := "boot_" + hex.EncodeToString(b)
	ctx := context.Background()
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
	return dsn + "&currentSchema=" + schema, schema
}

// bootLogs is a stderr that tests can read while the service writes.
type bootLogs struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *bootLogs) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *bootLogs) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// bootServer is one running service.
type bootServer struct {
	plain, secure net.Addr
	logs          *bootLogs
	cancel        context.CancelFunc
	done          chan error
}

// bootStart runs the service until the test ends. With cfg nil it goes
// through run (config.Load from the environment); otherwise through serve.
func bootStart(t *testing.T, cfg *config.Config) *bootServer {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	s := &bootServer{logs: &bootLogs{}, cancel: cancel, done: make(chan error, 1)}
	up := make(chan [2]net.Addr, 1)
	listening := func(plain, secure net.Addr) { up <- [2]net.Addr{plain, secure} }
	go func() {
		if cfg == nil {
			s.done <- run(ctx, listening)
		} else {
			s.done <- serve(ctx, *cfg, s.logs, listening)
		}
	}()
	select {
	case a := <-up:
		s.plain, s.secure = a[0], a[1]
	case err := <-s.done:
		cancel()
		t.Fatalf("the service stopped before listening: %v\n%s", err, s.logs)
	case <-time.After(60 * time.Second):
		cancel()
		t.Fatalf("the service never listened\n%s", s.logs)
	}
	t.Cleanup(func() { s.stop(t) })
	return s
}

// stop cancels the service and asserts it shut down without error. It is
// safe to call twice.
func (s *bootServer) stop(t *testing.T) {
	t.Helper()
	if s.done == nil {
		return
	}
	s.cancel()
	select {
	case err := <-s.done:
		if err != nil {
			t.Errorf("shutdown: %v\n%s", err, s.logs)
		}
	case <-time.After(30 * time.Second):
		t.Errorf("the service did not shut down\n%s", s.logs)
	}
	s.done = nil
}

func (s *bootServer) url(path string) string { return "http://" + s.plain.String() + path }

// bootLoadConfig is config.Load from the environment bootEnv set, with no
// grace before shutdown, so a TLS boot stops at once.
func bootLoadConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	cfg.ShutdownDelay = -1
	return &cfg
}

// bootGet does a GET and returns the status and body.
func bootGet(t *testing.T, client *http.Client, url string, header map[string]string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		if k == "Host" {
			req.Host = v
		} else {
			req.Header.Set(k, v)
		}
	}
	if client == nil {
		client = http.DefaultClient
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header, string(body)
}

// bootCheck returns the status of one named check in a health answer.
func bootCheck(t *testing.T, body, name string) string {
	t.Helper()
	var h struct {
		Checks []struct{ Name, Status string } `json:"checks"`
	}
	if err := json.Unmarshal([]byte(body), &h); err != nil {
		t.Fatalf("health body %q: %v", body, err)
	}
	for _, c := range h.Checks {
		if c.Name == name {
			return c.Status
		}
	}
	return "absent"
}

func bootWaitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("never: %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// AnonymousSurfaceReadinessTest#upWhenBothAnswer200Anonymously, against the
// real process: readiness is UP only because discovery and the key set answer
// the loopback probe; the service starts from an empty database, and stops
// cleanly when its context ends.
func TestBootRunServesTheAnonymousSurfaceAndStopsCleanly(t *testing.T) {
	bootEnv(t)
	// TLS asked for, but the deployer handed over no files: plain only.
	t.Setenv("QITS_INGRESS_TLS_ENABLED", "true")
	s := bootStart(t, nil)
	if s.secure != nil {
		t.Fatalf("a TLS listener without the deployer's files: %v", s.secure)
	}

	status, _, body := bootGet(t, nil, s.url("/idp/q/health/ready"), nil)
	if status != http.StatusOK {
		t.Fatalf("ready = %d %s", status, body)
	}
	for _, check := range []string{"database", "idp anonymous surface"} {
		if got := bootCheck(t, body, check); got != "UP" {
			t.Errorf("check %q = %s in %s", check, got, body)
		}
	}
	status, _, body = bootGet(t, nil, s.url("/idp/.well-known/openid-configuration"), nil)
	if status != http.StatusOK {
		t.Fatalf("discovery = %d %s", status, body)
	}
	var disc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.Unmarshal([]byte(body), &disc); err != nil {
		t.Fatal(err)
	}
	if disc.Issuer != "https://idp.qits.localhost" || !strings.HasSuffix(disc.JWKSURI, "/idp/jwks") {
		t.Errorf("discovery = %+v", disc)
	}
	// No certificate holder: no wellness probe for it.
	if status, _, body := bootGet(t, nil, s.url("/idp/q/health/well"), nil); status != http.StatusOK || bootCheck(t, body, "public-certificate-held") != "absent" {
		t.Errorf("well = %d %s", status, body)
	}

	addr := s.plain.String()
	s.stop(t)
	if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		c.Close()
		t.Errorf("%s still accepts connections after shutdown", addr)
	}
}

// The door is only an addition: with a token open and the public ingress away, the service starts, is
// ready and stops as always.
func TestBootWithThePublicIngressAway(t *testing.T) {
	bootEnv(t)
	t.Setenv("QITS_PUBLIC_ENDPOINT_HOST", "nobody.invalid")
	t.Setenv("QITS_PUBLIC_ENDPOINT_PORT", "8443")
	t.Setenv("QITS_NETWORK_ACCESS_URL", "http://"+bootClosedPort(t))
	s := bootStart(t, bootLoadConfig(t))
	pool, err := pgxpool.New(t.Context(), strings.Replace(os.Getenv("QITS_RESOURCE_DB_URL"), "currentSchema", "search_path", 1))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := domain.NewRegisterTokens(&db.Pool{Pool: pool}).MintConnecting(t.Context(), "test", time.Hour); err != nil {
		t.Fatal(err)
	}
	s.stop(t)
	s = bootStart(t, bootLoadConfig(t)) // it looks at once
	if status, _, body := bootGet(t, http.DefaultClient, s.url("/idp/join/"), nil); status != 200 || !strings.Contains(body, `"downloads":"https://nobody.invalid:8443"`) {
		t.Errorf("the page: %d", status)
	}
	bootWaitFor(t, "the door to try", func() bool { return strings.Contains(s.logs.String(), "opening the public path") })
	if status, _, body := bootGet(t, http.DefaultClient, s.url("/idp/q/health/ready"), nil); status != 200 {
		t.Errorf("readiness: %d %s", status, body)
	}
	s.stop(t)
}

func TestBootRefusesToStart(t *testing.T) {
	certFile, keyFile := bootDeployerPair(t, bootNewCA(t, "qits test root"), 1, 30*24*time.Hour, "*.qits."+bootDomain)
	closed := bootClosedPort(t)
	dropping, secondAttempt := bootDroppingDatabase(t)

	cases := []struct {
		name    string
		env     map[string]string
		ends    <-chan struct{} // run's context ends when this closes
		wantErr string
	}{
		{name: "bad configuration", env: map[string]string{"QITS_IDP_SESSION_TTL": "a fortnight"}, wantErr: "QITS_IDP_SESSION_TTL"},
		{name: "no database", env: map[string]string{"QITS_RESOURCE_DB_URL": ""}, wantErr: "QITS_RESOURCE_DB_URL is not set"},
		{name: "unreachable database", env: map[string]string{"QITS_RESOURCE_DB_URL": "jdbc:postgresql://" + dropping + "/idp?sslmode=disable"}, ends: secondAttempt, wantErr: "connect"},
		{name: "unusable eventstream URL", env: map[string]string{"QITS_RESOURCE_EVENTSTREAM_URL": "mysql://x"}, wantErr: "eventstream db config"},
		{name: "missing database", env: map[string]string{"QITS_RESOURCE_DB_URL": "nodb"}, wantErr: "does not exist"},
		{name: "missing eventstream database", env: map[string]string{"QITS_RESOURCE_EVENTSTREAM_URL": "nodb"}, wantErr: "open eventstream db"},
		{name: "unusable events address", env: map[string]string{"QITS_RESOURCE_EVENTSTREAM_URL": "schema", "QITS_EVENTS_URL": "ftp://events"}, wantErr: "init eventstream bus"},
		{name: "unreadable deployer files", env: map[string]string{"QITS_TLS_CERT_FILE": "/nonexistent/tls.crt", "QITS_TLS_KEY_FILE": "/nonexistent/tls.key"}, wantErr: "init tls certificate holder"},
		{name: "plain port unusable", env: map[string]string{"QITS_HTTP_ADDR": "127.0.0.1:notaport"}, wantErr: "notaport"},
		{name: "TLS port unusable", env: map[string]string{
			"QITS_TLS_CERT_FILE": certFile, "QITS_TLS_KEY_FILE": keyFile, "QITS_TLS_ADDR": "127.0.0.1:notaport",
			"QITS_CERTIFICATES_CLIENT_URL": "https://" + closed + "/certificates/api/public-certificate",
		}, wantErr: "notaport"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bootEnv(t)
			for k, v := range tc.env {
				switch v {
				case "schema":
					v = bootSchema(t)
				case "nodb": // the test server, a database it does not have
					v = otherDatabase(t, pgtest.DSN(t), "boot_no_such_database")
				}
				t.Setenv(k, v)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.ends != nil {
				go func() {
					select {
					case <-tc.ends:
						cancel()
					case <-ctx.Done():
					}
				}()
			}
			listened := false
			err := run(ctx, func(net.Addr, net.Addr) {
				listened = true
				cancel() // or run would serve for ever
			})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("run = %v, want an error naming %q", err, tc.wantErr)
			}
			if listened {
				t.Error("the service announced it was listening")
			}
		})
	}
}

// SelfIssuedTokenTest#theQitsClientMintsAPlatformTokenFromThisVeryProcess:
// the outbound bearer is minted in process (no loopback self-call) as the
// <environment>-qits-idp-goservice service client, and verifies against the
// process's own published key set. Here the caller is the eventstream bus
// (the optional branch): its durable PeerRevoked listener starts at the head
// of an empty log, reads one PeerRevoked from qits-events and claims it.
func TestBootEventstreamCarriesTheSelfIssuedTokenAndListens(t *testing.T) {
	bootEnv(t)
	var (
		mu      sync.Mutex
		bearers []string
	)
	revoked := `{"id":"00000000-0000-4000-8000-0000000000aa","name":"PeerRevoked",` +
		`"occurredAt":"2026-12-18T00:00:00Z","publisher":"qits-network-access-goservice",` +
		`"payload":"{\"peerId\":\"00000000-0000-4000-8000-0000000000bb\",\"kind\":\"DEVICE\",\"reason\":\"REVOKED\"}"}`
	events := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		bearers = append(bearers, r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path != "/events/api/events" || r.URL.Query().Get("name") != "PeerRevoked":
			http.NotFound(w, r)
		case r.URL.Query().Get("limit") == "1": // the head of the log: empty
			_, _ = io.WriteString(w, `{"events":[],"nextCursor":null}`)
		case r.URL.Query().Get("cursor") == "": // the catch-up from the start
			_, _ = io.WriteString(w, `{"events":[`+revoked+`],"nextCursor":null}`)
		default:
			_, _ = io.WriteString(w, `{"events":[],"nextCursor":null}`)
		}
	}))
	t.Cleanup(events.Close)
	idpURL, idpSchema := bootSchemaNamed(t)
	t.Setenv("QITS_RESOURCE_DB_URL", idpURL)
	esURL, esSchema := bootSchemaNamed(t)
	t.Setenv("QITS_RESOURCE_EVENTSTREAM_URL", esURL)
	t.Setenv("QITS_EVENTS_URL", events.URL)

	s := bootStart(t, nil)
	var bearer string
	bootWaitFor(t, "a call to qits-events", func() bool {
		mu.Lock()
		defer mu.Unlock()
		if len(bearers) > 0 {
			bearer = bearers[0]
		}
		return bearer != ""
	})
	token, ok := strings.CutPrefix(bearer, "Bearer ")
	if !ok {
		t.Fatalf("Authorization = %q", bearer)
	}
	claims := bootVerifyJWT(t, s.url("/idp/jwks"), token)
	if claims.Sub != "dev-qits-idp-goservice" || claims.Iss != "https://idp.qits.localhost" {
		t.Errorf("sub/iss = %q/%q", claims.Sub, claims.Iss)
	}
	if !slices.Contains(claims.Aud, "qits-platform") || !slices.Contains(claims.Groups, "qits:system") {
		t.Errorf("aud/groups = %v/%v", claims.Aud, claims.Groups)
	}

	es, err := pgxpool.New(context.Background(), pgtest.DSN(t)+"&search_path="+esSchema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(es.Close)
	bootWaitFor(t, "the PeerRevoked claimed by the listener", func() bool {
		var n int
		err := es.QueryRow(context.Background(),
			`select count(*) from consumed_event where listener_id = 'qits-idp-goservice.PeerRevoked' and event_id = '00000000-0000-4000-8000-0000000000aa'`).Scan(&n)
		return err == nil && n == 1
	})
	idp, err := pgxpool.New(context.Background(), pgtest.DSN(t)+"&search_path="+idpSchema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(idp.Close)
	bootWaitFor(t, "the ended device followed to the nodes, which this platform does not have", func() bool {
		var n int
		err := idp.QueryRow(context.Background(), `select count(*) from idp_ended_peer`).Scan(&n)
		return err == nil && n == 0
	})
	if status, _, body := bootGet(t, nil, s.url("/idp/q/health/ready"), nil); status != http.StatusOK {
		t.Errorf("ready with the eventstream on = %d %s", status, body)
	}
}

// The exporting branch: with an OTLP endpoint and an idp client id the logger
// also feeds the log bridge, and the shutdown flushes it to the endpoint with
// the self-issued bearer.
func TestBootExportsTelemetryAndFlushesOnShutdown(t *testing.T) {
	bootEnv(t)
	otlp := bootPlatformOTLP(t)
	t.Setenv("QITS_RESOURCE_IDP_CLIENT_ID", "dev-idp-client")
	s := bootStart(t, bootLoadConfig(t))
	if status, _, body := bootGet(t, nil, s.url("/idp/jwks"), nil); status != http.StatusOK {
		t.Fatalf("jwks = %d %s", status, body)
	}
	s.stop(t)
	if !otlp.got("/v1/logs") {
		t.Errorf("no OTLP logs reached the endpoint; paths %v", otlp.all())
	}
	for _, bearer := range otlp.bearers() {
		parts := strings.Split(strings.TrimPrefix(bearer, "Bearer "), ".")
		if !strings.HasPrefix(bearer, "Bearer ") || len(parts) != 3 {
			t.Fatalf("Authorization = %q, want a bearer JWT", bearer)
		}
		var claims bootClaims
		bootDecodeSegment(t, parts[1], &claims)
		if claims.Sub != "dev-idp-client" {
			t.Errorf("sub = %q", claims.Sub)
		}
	}
}

// Started by hand, without an idp client id, the service exports nothing, not
// even at shutdown, and says so once.
func TestBootWithoutClientIDExportsNoTelemetry(t *testing.T) {
	bootEnv(t)
	otlp := bootOTLP(t)
	s := bootStart(t, bootLoadConfig(t))
	if status, _, body := bootGet(t, nil, s.url("/idp/jwks"), nil); status != http.StatusOK {
		t.Fatalf("jwks = %d %s", status, body)
	}
	s.stop(t)
	if paths := otlp.all(); len(paths) != 0 {
		t.Errorf("telemetry was sent without a client id: %v", paths)
	}
	if n := strings.Count(s.logs.String(), "no idp client id, so no telemetry is exported"); n != 1 {
		t.Errorf("warned %d times\n%s", n, s.logs)
	}
	if !strings.Contains(s.logs.String(), "level=WARN") {
		t.Errorf("no WARN\n%s", s.logs)
	}
}

// DirectIngressTest: with the deployer's files idp serves TLS on its second
// port, from the handed-over certificate, with the same answers as on the
// plain port; a TLS request naming another host is 421 while the plain port
// does not check; CORS answers the landing page with credentials, a loopback
// page without, and a foreign page not at all.
// CertificateWithoutQitsCertificatesTest: qits-certificates cannot be
// reached (as on a cold boot), and idp still serves the files' certificate and
// is ready.
func TestBootDirectIngress(t *testing.T) {
	bootEnv(t)
	ca := bootNewCA(t, "qits test root")
	certFile, keyFile := bootDeployerPair(t, ca, 1, 30*24*time.Hour, "*.qits."+bootDomain)
	bootOTLP(t)
	t.Setenv("QITS_DOMAIN", bootDomain)
	t.Setenv("QITS_EVENTSTREAM_ENABLED", "false")
	t.Setenv("QITS_SERVED_HOSTS", bootHost)
	t.Setenv("QITS_TLS_CERT_FILE", certFile)
	t.Setenv("QITS_TLS_KEY_FILE", keyFile)
	unreachable := bootClosedPort(t)
	t.Setenv("QITS_CERTIFICATES_CLIENT_URL", "https://"+unreachable+"/certificates/api/public-certificate")
	t.Setenv("QITS_CERTIFICATES_CLIENT_ALLOWED_HOSTS", "https://"+unreachable)

	s := bootStart(t, bootLoadConfig(t))
	if s.secure == nil {
		t.Fatal("no TLS listener with the deployer's files")
	}
	bootWaitFor(t, "the failed fetch", func() bool {
		return strings.Contains(s.logs.String(), "could not be fetched")
	})

	serial, subject := bootServed(t, s.secure, bootHost)
	if serial != 1 || subject != "*.qits."+bootDomain {
		t.Errorf("served serial %d %q, want the deployer's 1", serial, subject)
	}

	tlsClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: bootHost}}}
	t.Cleanup(tlsClient.CloseIdleConnections)
	tlsURL := func(path string) string { return "https://" + s.secure.String() + path }

	// The same answers on both ports.
	for _, path := range []string{"/idp/jwks", "/idp/.well-known/openid-configuration", "/idp/q/health/ready"} {
		for name, u := range map[string]string{"plain": s.url(path), "tls": tlsURL(path)} {
			client := http.DefaultClient
			if name == "tls" {
				client = tlsClient
			}
			status, _, body := bootGet(t, client, u, map[string]string{"Host": bootHost})
			if status != http.StatusOK {
				t.Errorf("%s %s = %d %s", name, path, status, body)
			}
			if path == "/idp/.well-known/openid-configuration" && !strings.Contains(body, `"issuer":"https://`+bootHost+`"`) {
				t.Errorf("%s discovery issuer: %s", name, body)
			}
		}
	}
	if status, _, body := bootGet(t, nil, s.url("/idp/q/health/well"), nil); status != http.StatusOK || bootCheck(t, body, "public-certificate-held") != "UP" {
		t.Errorf("well = %d %s", status, body)
	}

	// 421 for another name on TLS; the plain port does not check.
	if status, _, _ := bootGet(t, tlsClient, tlsURL("/idp/jwks"), map[string]string{"Host": "projects.qits." + bootDomain}); status != http.StatusMisdirectedRequest {
		t.Errorf("TLS for another host = %d, want 421", status)
	}
	if status, _, _ := bootGet(t, nil, s.url("/idp/jwks"), map[string]string{"Host": "projects.qits." + bootDomain}); status != http.StatusOK {
		t.Errorf("plain for another host = %d, want 200", status)
	}

	// CORS on the TLS port.
	preflight := func(origin string) *http.Response {
		req, _ := http.NewRequest(http.MethodOptions, tlsURL("/idp/token"), nil)
		req.Host = bootHost
		req.Header.Set("Origin", origin)
		req.Header.Set("Access-Control-Request-Method", "POST")
		req.Header.Set("Access-Control-Request-Headers", "content-type")
		res, err := tlsClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res
	}
	landing := "https://qits." + bootDomain
	res := preflight(landing)
	if res.StatusCode != http.StatusNoContent ||
		res.Header.Get("Access-Control-Allow-Origin") != landing ||
		res.Header.Get("Access-Control-Allow-Credentials") != "true" ||
		!strings.Contains(res.Header.Get("Access-Control-Allow-Methods"), "POST") ||
		!strings.Contains(strings.ToLower(res.Header.Get("Access-Control-Allow-Headers")), "content-type") {
		t.Errorf("landing preflight = %d %v", res.StatusCode, res.Header)
	}
	loopback := "http://localhost:4200"
	res = preflight(loopback)
	if res.StatusCode != http.StatusNoContent ||
		res.Header.Get("Access-Control-Allow-Origin") != loopback ||
		res.Header.Get("Access-Control-Allow-Credentials") != "" {
		t.Errorf("loopback preflight = %d %v", res.StatusCode, res.Header)
	}
	status, header, _ := bootGet(t, tlsClient, tlsURL("/idp/.well-known/openid-configuration"), map[string]string{"Host": bootHost, "Origin": "https://example.org"})
	if status != http.StatusOK || header.Get("Access-Control-Allow-Origin") != "" || !strings.Contains(header.Get("Vary"), "Origin") {
		t.Errorf("foreign page = %d %v", status, header)
	}
}

// MemoryCertificateTest and AnyDeployerPairCase (the temporary pair), through
// the wiring: the holder main.go builds is run by the TLS server, asks
// qits-certificates with the self-issued bearer at start, and a certificate it
// takes is served from the next handshake on, with no restart.
func TestBootCertificateFromQitsCertificates(t *testing.T) {
	root := bootNewCA(t, "qits test root")
	platformCA := bootNewCA(t, "qits platform CA (test)")
	wildcard := "*.qits." + bootDomain

	cases := []struct {
		name     string
		deployer *bootCA // issuer of the deployer's serial-1 pair
		served   string  // QITS_SERVED_HOSTS
		answer   func(t *testing.T) bootAnswer
		taken    int64 // serial served after the fetch; 1 is the deployer's
		logged   string
	}{
		{
			name: "a newer certificate that adds no served name is not taken", deployer: root, served: bootHost,
			answer: func(t *testing.T) bootAnswer { return bootIssueAnswer(t, root, 2, 40*24*time.Hour, wildcard) },
			taken:  1, logged: "a newer public certificate is not taken",
		},
		{
			name: "an invalid pair is refused and the held one kept", deployer: root, served: bootHost + "," + bootOther,
			answer: func(t *testing.T) bootAnswer {
				good := bootIssueAnswer(t, root, 4, 50*24*time.Hour, wildcard, bootOther)
				good.Key = bootIssueAnswer(t, root, 5, 50*24*time.Hour, bootOther).Key
				return good
			},
			taken: 1, logged: "could not be fetched",
		},
		{
			name: "one that covers a further served name is taken", deployer: root, served: bootHost + "," + bootOther,
			answer: func(t *testing.T) bootAnswer {
				return bootIssueAnswer(t, root, 6, 60*24*time.Hour, wildcard, bootOther)
			},
			taken: 6,
		},
		{
			name: "a public certificate replaces the deployer's temporary one", deployer: platformCA, served: bootHost,
			answer: func(t *testing.T) bootAnswer { return bootIssueAnswer(t, root, 2, 40*24*time.Hour, wildcard) },
			taken:  2,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bootEnv(t)
			certFile, keyFile := bootDeployerPair(t, tc.deployer, 1, 30*24*time.Hour, wildcard)
			answer := tc.answer(t)
			fake := bootFakeCertificates(t, answer)
			bootOTLP(t)
			t.Setenv("QITS_DOMAIN", bootDomain)
			t.Setenv("QITS_EVENTSTREAM_ENABLED", "false")
			t.Setenv("QITS_SERVED_HOSTS", tc.served)
			t.Setenv("QITS_TLS_CERT_FILE", certFile)
			t.Setenv("QITS_TLS_KEY_FILE", keyFile)

			s := bootStart(t, bootLoadConfig(t))
			bootWaitFor(t, "a fetch", func() bool { return len(fake.asks()) > 0 })
			if tc.logged != "" {
				bootWaitFor(t, tc.logged, func() bool { return strings.Contains(s.logs.String(), tc.logged) })
			}
			bootWaitFor(t, fmt.Sprintf("serial %d on a new handshake", tc.taken), func() bool {
				serial, _ := bootServed(t, s.secure, bootHost)
				return serial == tc.taken
			})
			if tc.taken != 1 {
				// The swap is acknowledged: the holder asks again naming the new serial.
				bootWaitFor(t, "the acknowledgement", func() bool {
					return slices.Contains(fake.asks(), fmt.Sprintf(`"%x"`, tc.taken))
				})
			}
			if status, _, body := bootGet(t, nil, s.url("/idp/q/health/ready"), nil); status != http.StatusOK {
				t.Errorf("ready = %d %s", status, body)
			}
			if b := fake.bearer(); !strings.HasPrefix(b, "Bearer ey") {
				t.Errorf("qits-certificates was asked with %q, want the self-issued bearer", b)
			}
		})
	}
}

// The certificate listener main.go puts on the bus when a holder exists: a
// CertificateIssued for a certificate that covers a further served name makes
// the holder fetch again, and the next handshake gets the new certificate,
// with no restart. qits-certificates answers the start fetch with 304 (the
// deployer's serial 1 is what it holds), and the holder then waits for its
// deadline weeks away, so a second fetch can only come from the event.
func TestBootCertificateEventFetchesTheNewCertificate(t *testing.T) {
	bootEnv(t)
	root := bootNewCA(t, "qits test root")
	wildcard := "*.qits." + bootDomain
	certFile, keyFile := bootDeployerPair(t, root, 1, 30*24*time.Hour, wildcard)
	wider := bootIssueAnswer(t, root, 6, 60*24*time.Hour, wildcard, bootOther)

	var (
		mu    sync.Mutex
		asks  []string // If-None-Match of every fetch
		auths []string
	)
	certs := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inm := r.Header.Get("If-None-Match")
		mu.Lock()
		asks = append(asks, inm)
		auths = append(auths, r.Header.Get("Authorization"))
		first := len(asks) == 1
		mu.Unlock()
		if first || inm == `"`+wider.Serial+`"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(wider)
	}))
	t.Cleanup(certs.Close)
	fetches := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(asks)
	}

	issued := `{"id":"00000000-0000-4000-8000-0000000000cc","name":"CertificateIssued",` +
		`"occurredAt":"2026-12-18T00:00:00Z","publisher":"qits-certificates-goservice",` +
		`"payload":"{\"kind\":\"public\",\"serial\":\"6\",\"names\":[\"` + wildcard + `\",\"` + bootOther + `\"]}"}`
	events := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		q := r.URL.Query()
		switch {
		case r.URL.Path != "/events/api/events":
			http.NotFound(w, r)
		case q.Get("limit") == "1" || q.Get("cursor") != "": // the head, and past the last event
			_, _ = io.WriteString(w, `{"events":[],"nextCursor":null}`)
		case strings.Contains(q.Get("name"), "CertificateIssued"):
			_, _ = io.WriteString(w, `{"events":[`+issued+`],"nextCursor":null}`)
		default: // PeerRevoked: nothing
			_, _ = io.WriteString(w, `{"events":[],"nextCursor":null}`)
		}
	}))
	t.Cleanup(events.Close)

	esURL, esSchema := bootSchemaNamed(t)
	bootOTLP(t)
	t.Setenv("QITS_DOMAIN", bootDomain)
	t.Setenv("QITS_RESOURCE_EVENTSTREAM_URL", esURL)
	t.Setenv("QITS_EVENTS_URL", events.URL)
	t.Setenv("QITS_SERVED_HOSTS", bootHost+","+bootOther)
	t.Setenv("QITS_TLS_CERT_FILE", certFile)
	t.Setenv("QITS_TLS_KEY_FILE", keyFile)
	t.Setenv("QITS_CERTIFICATES_CLIENT_URL", certs.URL+"/certificates/api/public-certificate")
	t.Setenv("QITS_CERTIFICATES_CLIENT_ALLOWED_HOSTS", certs.URL)
	t.Setenv("QITS_TRUST_ANCHORS", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certs.Certificate().Raw})))

	s := bootStart(t, bootLoadConfig(t))
	if s.secure == nil {
		t.Fatal("no TLS listener with the deployer's files")
	}

	bootWaitFor(t, "serial 6 on a new handshake", func() bool {
		serial, _ := bootServed(t, s.secure, bootOther)
		return serial == 6
	})
	got := fetches()
	if len(got) < 2 || got[0] != `"1"` {
		t.Fatalf("fetches (If-None-Match) = %q: want the start fetch naming the deployer's serial, then the event's", got)
	}
	// The swap is acknowledged with the new serial.
	bootWaitFor(t, "the acknowledgement", func() bool { return slices.Contains(fetches(), `"6"`) })
	mu.Lock()
	for _, a := range auths {
		if !strings.HasPrefix(a, "Bearer ey") {
			t.Errorf("qits-certificates was asked with %q", a)
		}
	}
	mu.Unlock()

	es, err := pgxpool.New(context.Background(), pgtest.DSN(t)+"&search_path="+esSchema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(es.Close)
	bootWaitFor(t, "the CertificateIssued claimed by the certificates listener", func() bool {
		var n int
		err := es.QueryRow(context.Background(),
			`select count(*) from consumed_event where listener_id = 'qits-idp-goservice.certificates' and event_id = '00000000-0000-4000-8000-0000000000cc'`).Scan(&n)
		return err == nil && n == 1
	})
	if status, _, body := bootGet(t, nil, s.url("/idp/q/health/ready"), nil); status != http.StatusOK {
		t.Errorf("ready = %d %s", status, body)
	}
}

// --- certificates -----------------------------------------------------------

type bootCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func bootNewCA(t *testing.T, cn string) *bootCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1000),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &bootCA{cert: cert, key: key}
}

// bootIssue returns the PEM chain (leaf, issuer) and PEM key of a leaf.
func bootIssue(t *testing.T, ca *bootCA, serial int64, validity time.Duration, names ...string) (chain, key []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(validity),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &k.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	chain = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})...)
	return chain, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
}

// bootDeployerPair writes the deployer's files, as swarm secrets would.
func bootDeployerPair(t *testing.T, ca *bootCA, serial int64, validity time.Duration, names ...string) (certFile, keyFile string) {
	t.Helper()
	chain, key := bootIssue(t, ca, serial, validity, names...)
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certFile, chain, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, key, 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

// bootServed is the serial and subject CN the TLS port presents for sni.
func bootServed(t *testing.T, addr net.Addr, sni string) (int64, string) {
	t.Helper()
	conn, err := tls.Dial("tcp", addr.String(), &tls.Config{ServerName: sni, InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	defer conn.Close()
	leaf := conn.ConnectionState().PeerCertificates[0]
	return leaf.SerialNumber.Int64(), leaf.Subject.CommonName
}

// bootClosedPort is a loopback address nothing listens on.
func bootClosedPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}

// bootAnswer is qits-certificates' API A1 answer.
type bootAnswer struct {
	Kind   string `json:"kind"`
	Serial string `json:"serial"`
	Chain  string `json:"chain"`
	Key    string `json:"key"`
}

func bootIssueAnswer(t *testing.T, ca *bootCA, serial int64, validity time.Duration, names ...string) bootAnswer {
	t.Helper()
	chain, key := bootIssue(t, ca, serial, validity, names...)
	return bootAnswer{Kind: "public", Serial: fmt.Sprintf("%x", serial), Chain: string(chain), Key: string(key)}
}

// bootCertificates is a fake qits-certificates on TLS, trusted through
// QITS_TRUST_ANCHORS and allowed the bearer through the allowed hosts.
type bootCertificates struct {
	mu       sync.Mutex
	ifNone   []string
	lastAuth string
}

func (f *bootCertificates) asks() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.ifNone)
}

func (f *bootCertificates) bearer() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastAuth
}

func bootFakeCertificates(t *testing.T, answer bootAnswer) *bootCertificates {
	t.Helper()
	f := &bootCertificates{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inm := r.Header.Get("If-None-Match")
		f.mu.Lock()
		f.ifNone = append(f.ifNone, inm)
		f.lastAuth = r.Header.Get("Authorization")
		f.mu.Unlock()
		if inm == `"`+answer.Serial+`"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(answer)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("QITS_CERTIFICATES_CLIENT_URL", srv.URL+"/certificates/api/public-certificate")
	t.Setenv("QITS_CERTIFICATES_CLIENT_ALLOWED_HOSTS", srv.URL)
	t.Setenv("QITS_TRUST_ANCHORS", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	return f
}

// --- telemetry ---------------------------------------------------------------

type bootCollector struct {
	mu    sync.Mutex
	paths []string
	auths []string
}

func (c *bootCollector) bearers() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.auths)
}

func (c *bootCollector) got(path string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Contains(c.paths, path)
}

func (c *bootCollector) all() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.paths)
}

// bootOTLP points the exporters at a loopback collector, so a boot with
// QITS_DOMAIN set never dials the platform's observability host.
func bootOTLP(t *testing.T) *bootCollector {
	t.Helper()
	c := &bootCollector{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		c.mu.Lock()
		c.paths = append(c.paths, r.URL.Path)
		c.auths = append(c.auths, r.Header.Get("Authorization"))
		c.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("QITS_TELEMETRY_ENDPOINT", srv.URL)
	return c
}

// bootPlatformOTLP is bootOTLP behind a made-up platform host: the bearer only
// goes to https hosts of QITS_DOMAIN, so the default transport hands that
// host's requests to the loopback collector.
func bootPlatformOTLP(t *testing.T) *bootCollector {
	t.Helper()
	c := bootOTLP(t)
	local, err := url.Parse(os.Getenv("QITS_TELEMETRY_ENDPOINT"))
	if err != nil {
		t.Fatal(err)
	}
	const host = "observability.qits.example.test" // .test never resolves
	t.Setenv("QITS_DOMAIN", "example.test")
	t.Setenv("QITS_TELEMETRY_ENDPOINT", "https://"+host)
	prev := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = prev })
	http.DefaultTransport = bootRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == host {
			r = r.Clone(r.Context())
			r.URL.Scheme, r.URL.Host = local.Scheme, local.Host
		}
		return prev.RoundTrip(r)
	})
	return c
}

type bootRoundTrip func(*http.Request) (*http.Response, error)

func (f bootRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// --- tokens ------------------------------------------------------------------

type bootClaims struct {
	Iss    string   `json:"iss"`
	Sub    string   `json:"sub"`
	Aud    []string `json:"aud"`
	Groups []string `json:"groups"`
}

// bootVerifyJWT checks token's RS256 signature against the published key set
// and returns its claims.
func bootVerifyJWT(t *testing.T, jwksURL, token string) bootClaims {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", token)
	}
	var header struct{ Alg, Kid string }
	bootDecodeSegment(t, parts[0], &header)
	if header.Alg != "RS256" {
		t.Fatalf("alg = %q", header.Alg)
	}
	_, _, body := bootGet(t, nil, jwksURL, nil)
	var set struct {
		Keys []struct{ Kid, N, E string } `json:"keys"`
	}
	if err := json.Unmarshal([]byte(body), &set); err != nil {
		t.Fatal(err)
	}
	var pub *rsa.PublicKey
	for _, k := range set.Keys {
		if k.Kid == header.Kid {
			n, _ := base64.RawURLEncoding.DecodeString(k.N)
			e, _ := base64.RawURLEncoding.DecodeString(k.E)
			pub = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		}
	}
	if pub == nil {
		t.Fatalf("kid %q is not published: %s", header.Kid, body)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		t.Fatalf("signature: %v", err)
	}
	var claims bootClaims
	bootDecodeSegment(t, parts[1], &claims)
	return claims
}

func bootDecodeSegment(t *testing.T, seg string, into any) {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(seg)
	if err == nil {
		err = json.Unmarshal(raw, into)
	}
	if err != nil {
		t.Fatalf("JWT segment: %v", err)
	}
}

// otherDatabase is dsn naming the database name instead. It swaps the URL's
// path rather than a "/postgres" substring, so it holds whatever database
// pgtest hands out.
func otherDatabase(t *testing.T, dsn, name string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String()
}

// bootDroppingDatabase is a database that never answers: it drops the first
// connection and holds every later one. The channel closes at the second
// connection. A caller needs sslmode=disable, or one attempt connects twice.
func bootDroppingDatabase(t *testing.T) (string, <-chan struct{}) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	second := make(chan struct{})
	go func() {
		for n := 1; ; n++ {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if n == 1 {
				c.Close()
				continue
			}
			defer c.Close() // held until the listener closes
			if n == 2 {
				close(second)
			}
		}
	}()
	return l.Addr().String(), second
}
