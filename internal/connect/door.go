package connect

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"log/slog"
	"net/http"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/metric"

	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/downloadkeys"
	"qits.wohlben.eu/qits-integrations-golib/publicclaim"
)

// DoorTokens is what the Door needs of the register tokens.
type DoorTokens interface {
	DoorOpen(ctx context.Context) (bool, error)
	EndedKeys(ctx context.Context) ([]domain.EndedKey, error)
	SigningKey(ctx context.Context) (*downloadkeys.Key, error)
}

// Workload is the certificate that names the idp to the ingress (trust.Workload).
type Workload interface {
	Run(ctx context.Context)
	GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error)
}

// Door holds the connection to the public ingress while a token is open, and only then. The database
// alone decides, and every task looks for itself: there is no leader, no message between tasks, and
// nothing to repair after a crash.
type Door struct {
	Tokens   DoorTokens
	Handler  http.Handler // Site.Public
	Workload Workload
	// PublicOrigin is https://<public host>, or "": then there is no ingress and no door.
	PublicOrigin string
	Log          *slog.Logger
	// Roots are the CAs of the ingress and of the public address; nil: those of the system.
	Roots *x509.CertPool
	// Every is how often it looks, 15 s; DrainTimeout how long a running request may take when it
	// closes, 10 s.
	Every, DrainTimeout time.Duration
	// BlindFor is how long the door stays open while the database cannot be read, 5 minutes;
	// OverdueAfter after how long without an open token an open session is a fault, 7 minutes.
	BlindFor, OverdueAfter time.Duration

	serve    func(context.Context, publicclaim.Options) error // publicclaim.ServeIngress; tests replace it
	running  atomic.Int32                                     // the sessions that have not ended
	lastOpen atomic.Int64                                     // when a token was last seen open, Unix ns
	overdue  atomic.Bool

	once  sync.Once
	wake  chan struct{}
	probe chan struct{}
}

const (
	lookEvery    = 15 * time.Second
	drainTimeout = 10 * time.Second
	blindFor     = 5 * time.Minute
	// Longer than blindFor and a drain, which are no fault.
	overdueAfter = 7 * time.Minute

	// MetricOverdue is read by a rule of .config/qits/observability.yml.
	MetricOverdue = "qits.idp.public.door.overdue"
)

func (d *Door) init() {
	d.once.Do(func() {
		d.wake, d.probe = make(chan struct{}, 1), make(chan struct{}, 1)
		if d.Every == 0 {
			d.Every = lookEvery
		}
		if d.DrainTimeout == 0 {
			d.DrainTimeout = drainTimeout
		}
		if d.BlindFor == 0 {
			d.BlindFor = blindFor
		}
		if d.OverdueAfter == 0 {
			d.OverdueAfter = overdueAfter
		}
		if d.serve == nil {
			d.serve = publicclaim.ServeIngress
		}
	})
}

// Wake makes this task look now: a token was made or revoked.
func (d *Door) Wake() {
	d.init()
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// Run looks until ctx ends, and returns when the last session has drained.
func (d *Door) Run(ctx context.Context) {
	d.init()
	if d.PublicOrigin == "" {
		d.Log.Info("no public host, so devices are connected on the private network only")
		return
	}
	// Beside the loop, so that it also sees a loop that hangs.
	watching, stop := context.WithCancel(context.WithoutCancel(ctx))
	defer stop()
	go d.watch(watching)
	var st doorState
	defer st.sessions.Wait()
	defer st.close()
	for {
		d.look(ctx, &st)
		select {
		case <-ctx.Done():
			return
		case <-d.wake:
		case <-time.After(d.Every):
		}
	}
}

// doorState is what Run remembers. Losing it loses nothing.
type doorState struct {
	sessions sync.WaitGroup
	cancel   context.CancelFunc // of the open session, nil while closed
	done     chan struct{}      // closed when that session is over
	issuer   *publicclaim.Issuer
	told     map[string]time.Time // the ended keys that issuer has, until when
	blind    time.Time            // since when the database cannot be read
}

func (st *doorState) close() {
	if st.cancel != nil {
		st.cancel()
	}
	st.cancel, st.done, st.issuer, st.told = nil, nil, nil, nil
}

func (d *Door) look(ctx context.Context, st *doorState) {
	defer func() {
		if p := recover(); p != nil {
			d.Log.Error("the look at the public path panicked", "panic", p, "stack", string(debug.Stack()))
		}
	}()
	if st.done != nil {
		select {
		case <-st.done: // it ended by itself; open another
			st.close()
		default:
		}
	}
	reading, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	open, err := d.Tokens.DoorOpen(reading)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		if st.blind.IsZero() {
			st.blind = time.Now()
			d.Log.Warn("the open register tokens could not be read; the public path stays as it is. Said once until it works.", "error", err)
		}
		if st.cancel != nil && time.Since(st.blind) > d.BlindFor {
			d.Log.Error("closing the public path: the open register tokens could not be read", "since", st.blind, "error", err)
			st.close()
		}
		return
	}
	st.blind = time.Time{}
	if open {
		d.lastOpen.Store(time.Now().UnixNano())
	}
	switch {
	case !open && st.cancel != nil:
		d.Log.Info("no register token is open: closing the public path")
		st.close()
	case open && st.cancel == nil:
		key, err := d.Tokens.SigningKey(reading)
		if err != nil {
			d.Log.Error("the public path stays closed", "error", err)
			return
		}
		d.Log.Info("a register token is open: opening the public path", "path", PublicPrefix)
		d.open(ctx, st, key)
	}
	if st.cancel != nil {
		d.tellEnded(reading, st)
	}
}

func (d *Door) open(ctx context.Context, st *doorState, key *downloadkeys.Key) {
	ctx, st.cancel = context.WithCancel(ctx)
	done := make(chan struct{})
	st.done, st.told = done, map[string]time.Time{}
	st.issuer = &publicclaim.Issuer{PublicKeys: []ed25519.PublicKey{key.Public()}, Ended: func(ctx context.Context) ([]publicclaim.Ended, error) {
		keys, err := d.Tokens.EndedKeys(ctx)
		out := make([]publicclaim.Ended, 0, len(keys))
		for _, k := range keys {
			out = append(out, publicclaim.Ended{ID: k.ID, Until: k.Until})
		}
		return out, err
	}}
	issuer := st.issuer
	guarded := func(what string, f func()) {
		defer func() {
			if p := recover(); p != nil {
				d.Log.Error(what+" panicked", "panic", p, "stack", string(debug.Stack()))
			}
		}()
		f()
	}
	st.sessions.Go(func() { guarded("the workload certificate", func() { d.Workload.Run(ctx) }) })
	d.running.Add(1)
	st.sessions.Go(func() {
		defer close(done)
		defer d.running.Add(-1)
		guarded("the session with the public ingress", func() {
			// Never another handler and never another prefix: this is the only call.
			if err := d.serve(ctx, publicclaim.Options{
				Prefixes: []string{PublicPrefix}, Handler: d.Handler, Workload: d.Workload, Issuer: issuer, Roots: d.Roots, Log: d.Log,
				MaxBodyBytes: maxRedeemBytes, BodyTimeout: 10 * time.Second, MaxStreams: 8, MaxRequestDuration: 10 * time.Minute,
				DrainTimeout: d.DrainTimeout,
			}); err != nil {
				d.Log.Error("the public path could not be opened; the private side serves without it", "error", err)
			}
		})
	})
}

// watch says when a session is open that should not be: only the idp knows whether a token is open. It
// is a WARN and a gauge, whose rule opens the ticket.
func (d *Door) watch(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(d.Every):
		}
		last := time.Unix(0, d.lastOpen.Load())
		overdue := d.running.Load() > 0 && time.Since(last) > d.OverdueAfter
		switch was := d.overdue.Swap(overdue); {
		case overdue && !was:
			d.Log.Warn("the public path is open although no register token is", "path", PublicPrefix, "last token seen open", last)
		case was && !overdue:
			d.Log.Info("the public path is no longer open without a register token")
		}
	}
}

// RegisterGauge registers the gauge of watch: 1 while a session is open that should not be.
func (d *Door) RegisterGauge(meter metric.Meter) error {
	_, err := meter.Int64ObservableGauge(MetricOverdue, metric.WithUnit("1"),
		metric.WithDescription("1 while the public path is open although no register token is"),
		metric.WithInt64Callback(func(_ context.Context, o metric.Int64Observer) error {
			var v int64
			if d.overdue.Load() {
				v = 1
			}
			o.Observe(v)
			return nil
		}))
	return err
}

// tellEnded tells the ingress of each key once. A new session reads them all by itself.
func (d *Door) tellEnded(ctx context.Context, st *doorState) {
	keys, err := d.Tokens.EndedKeys(ctx)
	if err != nil {
		d.Log.Warn("the ended download keys could not be read; trying again", "error", err)
		return
	}
	for id, until := range st.told {
		if time.Now().After(until) {
			delete(st.told, id)
		}
	}
	for _, k := range keys {
		if _, told := st.told[k.ID]; !told {
			st.issuer.End(k.ID, k.Until)
			st.told[k.ID] = k.Until
		}
	}
}

// PublicLink is the page on the public host for a token, or "" without one. The part after # never
// reaches a server.
func (d *Door) PublicLink(key, token string) string {
	if d.PublicOrigin == "" {
		return ""
	}
	return d.PublicOrigin + PublicPrefix + "/?k=" + key + "#t=" + token
}

// Await wakes the door and waits, at most 15 s, until the page answers at its public address with key.
// It asks 4 times at most: the ingress refuses an address after 10 wrong keys a minute.
func (d *Door) Await(ctx context.Context, key string) bool {
	d.Wake()
	return d.await(ctx, key, 15*time.Second, 1, 2, 4, 6)
}

// AwaitOther is Await for a process that does not run the door itself. The service sees the new token
// within Every (15 s) and then opens the path, so this waits up to 45 s. It asks 7 times at most.
func (d *Door) AwaitOther(ctx context.Context, key string) bool {
	return d.await(ctx, key, 45*time.Second, 3, 5, 6, 6, 6, 7, 7)
}

func (d *Door) await(ctx context.Context, key string, atMost time.Duration, pauses ...time.Duration) bool {
	d.init()
	if d.PublicOrigin == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, atMost)
	defer cancel()
	select {
	case d.probe <- struct{}{}:
		defer func() { <-d.probe }()
	case <-ctx.Done():
		return false
	}
	client := &http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: d.Roots, MinVersion: tls.VersionTLS12}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       3 * time.Second,
	}
	for _, pause := range pauses {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(pause * time.Second):
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, d.PublicOrigin+PublicPrefix+"/?k="+key, nil)
		if err != nil {
			return false
		}
		if res, err := client.Do(req); err == nil {
			res.Body.Close()
			if res.StatusCode == http.StatusOK {
				return true
			}
		}
	}
	return false
}
