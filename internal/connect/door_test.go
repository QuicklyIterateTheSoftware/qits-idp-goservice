package connect_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"gopkg.in/yaml.v3"

	"qits.wohlben.eu/qits-idp-goservice/internal/connect"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/downloadkeys"
	"qits.wohlben.eu/qits-integrations-golib/publicclaim"
)

const publicHost = "p.example.test"

// ingress is the public ingress: its registration protocol, and a front that hands a request to a session.
type ingress struct {
	t    *testing.T
	ln   net.Listener
	pool *x509.CertPool
	leaf tls.Certificate
	away atomic.Bool // it takes no session

	mu       sync.Mutex
	sessions map[*yamux.Session]*claimed
	claims   int
	prefixes []string
	ended    map[string]int // key ids, how often told
	keys     []string
}

// claimed is a session with a claim.
type claimed struct {
	// ready is set by the issuer-keys line, the last of a session's start. A key that ends before it
	// can be told twice: with the list of all ended keys and by itself.
	ready    bool
	released bool
}

func newIngress(t *testing.T) *ingress {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	// One certificate is the CA, the ingress and the workload.
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, DNSNames: []string{publicHost},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	i := &ingress{t: t, pool: x509.NewCertPool(), leaf: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, sessions: map[*yamux.Session]*claimed{}, ended: map[string]int{}}
	i.pool.AddCert(ca)
	i.ln, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(i.stop)
	go i.accept()
	return i
}

func (i *ingress) accept() {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"public-ingress/1"}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: i.pool, Certificates: []tls.Certificate{i.leaf}}
	for {
		raw, err := i.ln.Accept()
		if err != nil {
			return
		}
		if i.away.Load() {
			_ = raw.Close()
			continue
		}
		go i.handle(tls.Server(raw, cfg))
	}
}

func (i *ingress) handle(c *tls.Conn) {
	defer c.Close()
	if c.Handshake() != nil || c.ConnectionState().NegotiatedProtocol != "public-ingress/1" {
		return
	}
	cfg := yamux.DefaultConfig()
	cfg.LogOutput = io.Discard
	s, err := yamux.Server(c, cfg)
	if err != nil {
		return
	}
	control, err := s.AcceptStream()
	if err != nil {
		return
	}
	defer func() { i.mu.Lock(); delete(i.sessions, s); i.mu.Unlock() }()
	state := &claimed{}
	lines := bufio.NewScanner(control)
	lines.Buffer(nil, 64<<10)
	for lines.Scan() {
		var m publicclaim.Message
		if json.Unmarshal(lines.Bytes(), &m) != nil {
			return
		}
		i.mu.Lock()
		switch m.Op {
		case "claim":
			i.claims++
			i.prefixes = m.Prefixes
			i.sessions[s] = state
			raw, _ := json.Marshal(publicclaim.Message{Op: "claimed", Prefixes: m.Prefixes, Task: "t"})
			_, _ = control.Write(append(raw, '\n'))
		case "ended":
			for _, e := range m.Ended {
				i.ended[e.ID]++
			}
		case "issuer-keys":
			i.keys = m.Keys
			state.ready = true
		case "release":
			state.released = true
		}
		i.mu.Unlock()
	}
}

// drop ends every session, as an ingress that restarts; stop also closes its port.
func (i *ingress) drop() {
	i.mu.Lock()
	defer i.mu.Unlock()
	for s := range i.sessions {
		_ = s.Close()
	}
}
func (i *ingress) stop() { _ = i.ln.Close(); i.drop() }

// leave ends every session and takes no new one. It keeps its port, which another process could take.
func (i *ingress) leave() { i.away.Store(true); i.drop() }

// open are the sessions with a claim that are past their start.
func (i *ingress) open() (n int) {
	i.mu.Lock()
	defer i.mu.Unlock()
	for s, state := range i.sessions {
		if state.ready && !state.released && !s.IsClosed() {
			n++
		}
	}
	return n
}

func (i *ingress) told(id string) int { i.mu.Lock(); defer i.mu.Unlock(); return i.ended[id] }

// get sends a request to a session.
func (i *ingress) get(method, target, body string) (int, string) {
	i.t.Helper()
	i.mu.Lock()
	var via *yamux.Session
	for s, state := range i.sessions {
		if !state.released {
			via = s
		}
	}
	i.mu.Unlock()
	if via == nil {
		return http.StatusServiceUnavailable, ""
	}
	stream, err := via.OpenStream()
	if err != nil {
		i.t.Fatal(err)
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(stream, method+" "+target+" HTTP/1.1\r\nHost: "+publicHost+"\r\nContent-Type: application/json\r\nCookie: qits-session=x\r\nConnection: close\r\nContent-Length: "+itoa(len(body))+"\r\n\r\n"+body)
	res, err := http.ReadResponse(bufio.NewReader(stream), nil)
	if err != nil {
		i.t.Fatalf("%s %s: %v", method, target, err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(raw)
}

func itoa(n int) string { raw, _ := json.Marshal(n); return string(raw) }

type workload struct{ c tls.Certificate }

func (w workload) Run(ctx context.Context) { <-ctx.Done() }
func (w workload) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return &w.c, nil
}

// task is one replica of the idp.
type task struct {
	*connect.Door
	log  *lockedLog
	stop func()
}

type lockedLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedLog) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func (i *ingress) task(t *testing.T, tokens connect.DoorTokens, h http.Handler, with ...func(*connect.Door)) *task {
	t.Helper()
	host, port, _ := net.SplitHostPort(i.ln.Addr().String())
	_ = host
	t.Setenv("QITS_PUBLIC_ENDPOINT_HOST", publicHost)
	t.Setenv("QITS_PUBLIC_ENDPOINT_PORT", port)
	log := &lockedLog{}
	d := &connect.Door{Tokens: tokens, Handler: h, Workload: workload{i.leaf}, PublicOrigin: "https://" + publicHost, Log: slog.New(slog.NewTextHandler(log, nil)),
		Roots: i.pool, Every: 20 * time.Millisecond, DrainTimeout: 2 * time.Second}
	// publicHost has no address, so the session goes to the listener.
	d.SetServe(func(ctx context.Context, o publicclaim.Options) error {
		o.Address, o.ServerName = i.ln.Addr().String(), publicHost
		return publicclaim.ServeIngress(ctx, o)
	})
	for _, f := range with {
		f(d)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); d.Run(ctx) }()
	stop := func() {
		cancel()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Error("the door does not end")
		}
	}
	t.Cleanup(stop)
	return &task{Door: d, log: log, stop: stop}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("never: " + what)
		}
	}
}

// never watches for a while in which the door looks many times.
func never(t *testing.T, what string, bad func() bool) {
	t.Helper()
	for end := time.Now().Add(400 * time.Millisecond); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if bad() {
			t.Fatal(what)
		}
	}
}

func (b *bench) site() http.Handler {
	return connect.NewSite(b.join, "https://"+publicHost, quiet()).Public()
}

// Criterion 3, over the whole life of a token, with a crash and two tasks.
func TestTheDoorIsOpenOnlyWhileATokenIs(t *testing.T) {
	b, i := newBench(t), newIngress(t)
	i.task(t, b.RegisterTokens, b.site())
	plain, err := b.RegisterTokens.Mint(t.Context(), "dev-client", time.Hour) // connects nothing
	if err != nil {
		t.Fatal(err)
	}
	never(t, "a connection without a token that connects", func() bool { return i.claims > 0 })

	m := b.invitation()
	eventually(t, "one session", func() bool { return i.open() == 1 })
	if len(i.prefixes) != 1 || i.prefixes[0] != "/connect" {
		t.Errorf("claimed %v", i.prefixes)
	}
	signer, _ := b.RegisterTokens.SigningKey(t.Context())
	eventually(t, "the issuer's key", func() bool {
		i.mu.Lock()
		defer i.mu.Unlock()
		return len(i.keys) == 1 && i.keys[0] == base64.RawURLEncoding.EncodeToString(signer.Public())
	})

	second := i.task(t, b.RegisterTokens, b.site()) // another task sees it without being told
	eventually(t, "two sessions", func() bool { return i.open() == 2 })
	second.stop()
	eventually(t, "one session after a task left", func() bool { return i.open() == 1 })

	i.drop() // the ingress restarts
	eventually(t, "the session again", func() bool { return i.open() == 1 && i.claims >= 3 })

	if err := b.RegisterTokens.Revoke(t.Context(), m.ID, "a"); err != nil {
		t.Fatal(err)
	}
	keyOf := func(m domain.ConnectingMint) (k string) {
		_ = b.Pool.QueryRow(t.Context(), "SELECT key_id FROM idp_register_token WHERE id = $1", m.ID).Scan(&k)
		return k
	}
	keyID := keyOf(m)
	eventually(t, "the ingress hears of the ended key", func() bool { return i.told(keyID) == 1 })
	never(t, "told again and again", func() bool { return i.told(keyID) > 1 })
	b.later(14 * time.Minute)
	never(t, "closed too early", func() bool { return i.open() == 0 })
	b.later(2 * time.Minute)
	eventually(t, "closed", func() bool { return i.open() == 0 })

	// The key of a used invitation is told before the door closes: afterwards nobody would.
	used := b.invitation()
	eventually(t, "open for the next one", func() bool { return i.open() == 1 })
	b.registers(used.Token, "alice")
	b.later(11 * time.Minute)
	eventually(t, "the ingress hears of the used key", func() bool { return i.told(keyOf(used)) == 1 })
	b.later(5 * time.Minute)
	eventually(t, "closed again", func() bool { return i.open() == 0 })

	// After a crash in either state the database decides again. The plain token is open all the time.
	claims := i.claims
	i.task(t, b.RegisterTokens, b.site())
	never(t, "a new task opens without a token", func() bool { return i.claims > claims })
	b.invitation()
	eventually(t, "both tasks open again", func() bool { return i.open() == 2 })
	if err := b.RegisterTokens.CheckOpen(t.Context(), plain.Token); err != nil {
		t.Error(err)
	}
}

// Criterion 8 through the real session: the guard of publicclaim and the handler together.
func TestThroughTheIngressOnlyThePageAndTheRedeem(t *testing.T) {
	b, i := newBench(t), newIngress(t)
	i.task(t, b.RegisterTokens, b.site())
	m := b.invitation()
	eventually(t, "open", func() bool { return i.open() == 1 })
	if status, body := i.get("GET", "/connect/?k="+m.Key, ""); status != 200 || !strings.Contains(body, "<title>Connect a device to qits</title>") {
		t.Errorf("the page: %d %.80s", status, body)
	}
	raw, _ := json.Marshal(ask(m.Token, wgKey()))
	if status, body := i.get("POST", "/connect/redeem?k="+m.Key, string(raw)); status != 201 || !strings.Contains(body, `"next":{`) {
		t.Errorf("the redeem: %d %s", status, body)
	}
	for _, target := range []string{"/", "/idp/", "/idp/login", "/idp/jwks", "/idp/api/users", "/idp/token", "/idp/q/health/ready", "/idp/join/", "/.well-known/openid-configuration",
		"/connect/../idp/api/users", "/connect/%2e%2e/idp/api/users", "/connect/..%2fidp/api/users", "/connect//idp/", "//idp/", "/connect/idp/login", "/connect%2f..%2fidp/", "/connect/x",
		"http://idp.qits.example.test/idp/api/users"} {
		for _, method := range []string{"GET", "POST"} {
			if status, body := i.get(method, target, ""); status != 400 && status != 404 {
				t.Errorf("%s %s: %d %.80s", method, target, status, body)
			}
		}
	}
}

// broken lets a test fail the reads of the door.
type broken struct {
	connect.DoorTokens
	open, key atomic.Bool
}

func (b *broken) DoorOpen(ctx context.Context) (bool, error) {
	if b.open.Load() {
		return false, errors.New("the database is away")
	}
	return b.DoorTokens.DoorOpen(ctx)
}
func (b *broken) SigningKey(ctx context.Context) (*downloadkeys.Key, error) {
	if b.key.Load() {
		return nil, errors.New("no key")
	}
	return b.DoorTokens.SigningKey(ctx)
}

func TestAReadThatFailsChangesNothingForAWhile(t *testing.T) {
	b, i := newBench(t), newIngress(t)
	tokens := &broken{DoorTokens: b.RegisterTokens}
	b.invitation()
	tokens.open.Store(true)
	i.task(t, tokens, b.site(), func(d *connect.Door) { d.BlindFor = 700 * time.Millisecond })
	never(t, "opened without knowing", func() bool { return i.claims > 0 })
	tokens.open.Store(false)
	eventually(t, "open", func() bool { return i.open() == 1 })
	tokens.open.Store(true)
	never(t, "one failed read closes it", func() bool { return i.open() == 0 })
	eventually(t, "closed after a while without knowing", func() bool { return i.open() == 0 })
	tokens.open.Store(false)
	eventually(t, "open again", func() bool { return i.open() == 1 })
}

func TestWithoutTheSigningKeyTheDoorStaysClosed(t *testing.T) {
	b, i := newBench(t), newIngress(t)
	b.invitation()
	tokens := &broken{DoorTokens: b.RegisterTokens}
	tokens.key.Store(true)
	i.task(t, tokens, b.site())
	never(t, "opened without its key", func() bool { return i.claims > 0 })
	tokens.key.Store(false)
	eventually(t, "open", func() bool { return i.open() == 1 })
}

// With the ingress away the door keeps trying, closes when the token ends, and Run still ends.
func TestTheIngressIsAway(t *testing.T) {
	b, i := newBench(t), newIngress(t)
	i.leave()
	task := i.task(t, b.RegisterTokens, b.site())
	b.invitation()
	eventually(t, "a failed dial", func() bool { return strings.Contains(task.log.String(), "no claim on") })
	i.away.Store(false)
	eventually(t, "open once it is back", func() bool { return i.open() == 1 })
	i.leave()
	b.later(2 * time.Hour)
	eventually(t, "the door closes while the ingress is away", func() bool { return strings.Contains(task.log.String(), "closing the public path") })
	b.sweeper.Sweep(t.Context())
}

func TestWithoutAPublicHostThereIsNoDoor(t *testing.T) {
	b := newBench(t)
	b.invitation()
	d := &connect.Door{Tokens: b.RegisterTokens, Log: quiet()}
	d.SetServe(func(context.Context, publicclaim.Options) error { t.Error("a session"); return nil })
	d.Run(t.Context()) // returns
	d.Wake()
	if d.PublicLink("k", "t") != "" || d.Await(t.Context(), "k") {
		t.Error("a public link without a host")
	}
}

// Nobody else can tell a door that stays open by mistake from one that is meant to be open. Two ways to
// get there: a session that does not end, and a loop that hangs.
func TestADoorThatStaysOpenIsAnAlarm(t *testing.T) {
	stuck := make(chan struct{})
	for name, tokens := range map[string]*fakeDoorTokens{"the session does not end": {}, "the loop hangs": {hang: stuck}} {
		t.Run(name, func(t *testing.T) {
			tokens.key, _ = downloadkeys.NewKey(make([]byte, 32))
			tokens.open.Store(true)
			leave := make(chan struct{})
			log := &lockedLog{}
			d := &connect.Door{Tokens: tokens, Handler: http.NotFoundHandler(), Workload: workload{}, PublicOrigin: "https://" + publicHost,
				Log: slog.New(slog.NewTextHandler(log, nil)), Every: 10 * time.Millisecond, OverdueAfter: 300 * time.Millisecond}
			d.SetServe(func(context.Context, publicclaim.Options) error { <-leave; return nil })
			reader := sdkmetric.NewManualReader()
			if err := d.RegisterGauge(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("test")); err != nil {
				t.Fatal(err)
			}
			gauge := func() int64 {
				var got metricdata.ResourceMetrics
				if err := reader.Collect(t.Context(), &got); err != nil {
					t.Fatal(err)
				}
				m := got.ScopeMetrics[0].Metrics[0]
				if m.Name != ruleMetric(t) {
					t.Fatalf("the rule reads %s, the gauge is %s", ruleMetric(t), m.Name)
				}
				return m.Data.(metricdata.Gauge[int64]).DataPoints[0].Value
			}
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() { defer close(done); d.Run(ctx) }()
			time.Sleep(500 * time.Millisecond)
			if gauge() != 0 || strings.Contains(log.String(), "WARN") {
				t.Errorf("an alarm while a token is open: %s", log)
			}
			tokens.open.Store(false)
			eventually(t, "the alarm", func() bool { return gauge() == 1 })
			time.Sleep(50 * time.Millisecond)
			if n := strings.Count(log.String(), "level=WARN"); n != 1 {
				t.Errorf("%d warnings: %s", n, log)
			}
			close(leave)
			eventually(t, "the alarm ends", func() bool { return gauge() == 0 })
			if tokens.hang != nil {
				close(stuck)
			}
			cancel()
			<-done
		})
	}
}

func ruleMetric(t *testing.T) string {
	raw, err := os.ReadFile("../../.config/qits/observability.yml")
	if err != nil {
		t.Fatal(err)
	}
	var file struct{ Rules []struct{ Metric string } }
	if err := yaml.Unmarshal(raw, &file); err != nil || len(file.Rules) != 2 || file.Rules[1].Metric != connect.MetricUnsettled {
		t.Fatal(file, err)
	}
	return file.Rules[0].Metric
}

type fakeDoorTokens struct {
	open atomic.Bool
	hang chan struct{} // where DoorOpen waits once no token is open
	key  *downloadkeys.Key
}

func (f *fakeDoorTokens) DoorOpen(context.Context) (bool, error) {
	if !f.open.Load() && f.hang != nil {
		<-f.hang
	}
	return f.open.Load(), nil
}
func (*fakeDoorTokens) EndedKeys(context.Context) ([]domain.EndedKey, error) { return nil, nil }
func (f *fakeDoorTokens) SigningKey(context.Context) (*downloadkeys.Key, error) {
	return f.key, nil
}

// The link is shown once the page answers at its public address.
func TestAwaitAsksThePublicAddress(t *testing.T) {
	var asked atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead || r.URL.String() != "/connect/?k=key" {
			t.Errorf("%s %s", r.Method, r.URL)
		}
		if asked.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	d := &connect.Door{PublicOrigin: srv.URL, Roots: roots, Log: quiet()}
	if !d.Await(t.Context(), "key") || asked.Load() != 2 {
		t.Errorf("asked %d times", asked.Load())
	}
	if got := d.PublicLink("key", "tok"); got != srv.URL+"/connect/?k=key#t=tok" {
		t.Errorf("link %s", got)
	}
	left, cancel := context.WithCancel(t.Context())
	cancel()
	if d.Await(left, "key") {
		t.Error("a caller who left waits")
	}
}
