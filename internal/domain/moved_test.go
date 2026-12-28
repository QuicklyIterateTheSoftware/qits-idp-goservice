package domain_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-idp-goservice/internal/config"
	"qits.wohlben.eu/qits-idp-goservice/internal/connect"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

type selfToken struct{}

func (selfToken) Token(context.Context) (string, error) { return "self", nil }

// moving is a person with a phone, the real listeners and follower, and a service of the nodes.
type moving struct {
	*testkit.Env
	mu              sync.Mutex // the follower asks for several devices at once
	t               *testing.T
	phone           uuid.UUID
	person          string
	refresh, url    string
	device          *atNodes                                 // what the nodes have with the id of the phone
	answer          func(w http.ResponseWriter, path string) // instead of that, unless nil
	asked           int
	log             safeLog
	follower        *connect.Follower
	revoked, remove eventstream.Listener
}

// safeLog is a log that several goroutines write.
type safeLog struct {
	mu sync.Mutex
	strings.Builder
}

func (l *safeLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.Builder.Write(p)
}

type atNodes struct {
	owner, key string
	removed    bool
}

func newMoving(t *testing.T) *moving {
	m := &moving{Env: testkit.Start(t, testkit.Options{}), t: t, phone: uuid.New()}
	m.refresh = signIn(t, m.Env, m.Cfg.AndroidClient, "alice", config.AndroidRedirectURI, &m.phone)
	alice, _, err := m.Users.ByUsername(t.Context(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	m.person = alice.UserID.String()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.asked++
		id, ours := strings.CutPrefix(r.URL.Path, "/nodes/api/devices/")
		switch {
		case !ours:
			t.Errorf("the nodes are asked %s %s", r.Method, r.URL)
		case m.answer != nil:
			m.answer(w, r.URL.Path)
		case m.device == nil || id != m.phone.String():
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"code":"unknown-device","message":"no such device"}`)
		default:
			if r.Method == http.MethodDelete {
				m.device.removed = true
			}
			at := "null"
			if m.device.removed {
				at = `"2026-12-28T00:00:00Z"`
			}
			_, _ = fmt.Fprintf(w, `{"id":%q,"owner":%q,"publicKey":%q,"createdAt":"2026-12-20T00:00:00Z","removedAt":%s}`, id, m.device.owner, m.device.key, at)
		}
	}))
	t.Cleanup(srv.Close)
	m.url = srv.URL
	m.restart(m.url)
	return m
}

// restart is another task of the idp, which knows only what the database remembers.
func (m *moving) restart(url string) {
	log := slog.New(slog.NewTextHandler(&m.log, nil))
	nodes := connect.NewNodes(url+"/nodes", selfToken{}, domain.NewNodesMemory(m.Pool), connect.NewNetworkAccess("", selfToken{}), log)
	m.follower = connect.NewFollower(nodes, log)
	m.follower.Sessions = m.Workstations
	m.revoked = domain.PeerRevokedListener(m.follower.PeerEnded, log)
	m.remove = domain.DeviceRemovedListener(m.Workstations.RevokeByDevice, log)
}

func (m *moving) says(status int, body string) {
	m.answer = func(w http.ResponseWriter, _ string) { w.WriteHeader(status); _, _ = io.WriteString(w, body) }
}

// seen makes the idp remember that the nodes have answered for devices.
func (m *moving) seen() {
	m.t.Helper()
	if err := domain.NewNodesMemory(m.Pool).SetHaveDevices(m.t.Context()); err != nil {
		m.t.Fatal(err)
	}
}

// oldEntryEnds is the event of qits-network-access, before anybody follows it to the nodes.
func (m *moving) oldEntryEnds(reason string) {
	m.t.Helper()
	if err := m.revoked.Handle(m.t.Context(), nil, peerRevoked(m.phone.String(), reason)); err != nil {
		m.t.Fatalf("the event stays owed and holds up all later ones: %v", err)
	}
}

func (m *moving) follow() { m.follower.Follow(m.t.Context()) }

// later lets the time pass in which a removed phone still has an access token.
func (m *moving) later() {
	m.t.Helper()
	if _, err := m.Pool.Exec(m.t.Context(), `update idp_ended_peer set recorded_at = recorded_at - interval '21 minutes'`); err != nil {
		m.t.Fatal(err)
	}
}

func (m *moving) owed() int {
	m.t.Helper()
	owed, err := m.Workstations.OwedPeers(m.t.Context())
	if err != nil {
		m.t.Fatal(err)
	}
	return len(owed)
}

func (m *moving) removedAtNodes(owner string) {
	m.t.Helper()
	payload, _ := json.Marshal(map[string]string{"deviceId": m.phone.String(), "owner": owner, "name": "phone", "publicKey": "pk", "address": "100.99.0.1", "reason": "removed"})
	if err := m.remove.Handle(m.t.Context(), nil, eventstream.Frame{ID: uuid.NewString(), Name: domain.DeviceRemovedName, Payload: string(payload)}); err != nil {
		m.t.Fatal(err)
	}
}

// signedIn uses the refresh token, as the phone does.
func (m *moving) signedIn() bool {
	m.t.Helper()
	next, _, err := m.Workstations.Refresh(m.t.Context(), m.Cfg.AndroidClient, m.refresh)
	if err != nil {
		if !strings.Contains(err.Error(), "invalid_grant") && domCode(err) != "invalid_grant" {
			m.t.Fatal(err)
		}
		return false
	}
	m.refresh = next.RefreshToken
	return true
}

// A phone moves by itself, with its id and key. Its person knows nothing of that and removes the entry they see.
// Whatever reason the event has, or none, as an older qits-network-access may send it: only MOVED is another case.
func TestALostPhoneThatMovedIsSignedOutAndOffBothNetworks(t *testing.T) {
	for _, reason := range []string{"REVOKED", "", "USER_DELETED", "moved", "SOMETHING_NEW"} {
		t.Run("reason "+reason, func(t *testing.T) {
			m := newMoving(t)
			m.device = &atNodes{owner: m.person, key: "pk"}
			m.oldEntryEnds(reason)
			if m.asked != 0 || m.signedIn() {
				t.Error("the sign-in did not end at once")
			}
			m.follow()
			if !m.device.removed {
				t.Error("the phone is still connected at the nodes")
			}
			m.later()
			if m.follow(); m.owed() != 0 {
				t.Error("the phone is looked for at the nodes for ever")
			}
		})
	}
}

// Days after the move the clean-up ends the old entry.
func TestAMovedPhoneStaysSignedInWhenItsOldEntryEnds(t *testing.T) {
	m := newMoving(t)
	m.device = &atNodes{owner: m.person, key: "pk"}
	m.oldEntryEnds("MOVED")
	m.follow()
	if !m.signedIn() || m.device.removed || m.owed() != 0 {
		t.Fatal("the phone moved, and the end of its old entry signed it out or disconnected it")
	}
	m.removedAtNodes(uuid.NewString())
	if !m.signedIn() {
		t.Fatal("somebody else's device with the id of the phone signed it out")
	}
	m.removedAtNodes(m.person)
	if m.signedIn() {
		t.Fatal("the lost phone was removed and is still signed in")
	}
}

// A MOVED that is not true keeps nobody signed in.
func TestAPhoneThatIsNotAtTheNodesIsSignedOut(t *testing.T) {
	for what, c := range map[string]func(m *moving){
		"it never moved":                     func(*moving) {},
		"it was removed at the nodes before": func(m *moving) { m.device = &atNodes{m.person, "pk", true} },
		"somebody else registered its id":    func(m *moving) { m.device = &atNodes{uuid.NewString(), "other", false} },
	} {
		t.Run(what, func(t *testing.T) {
			m := newMoving(t)
			c(m)
			m.oldEntryEnds("MOVED")
			if m.follow(); m.signedIn() || m.owed() != 0 {
				t.Error("the lost phone is still signed in")
			}
		})
	}
}

// Which device at the nodes goes with a removed one: anybody can register an id there.
func TestOnlyTheSameDeviceIsRemovedAtTheNodes(t *testing.T) {
	for what, c := range map[string]struct {
		device   func(m *moving) *atNodes
		signedIn bool // when it was removed
		goes     bool
	}{
		"the same key, and nobody signed in":        {func(*moving) *atNodes { return &atNodes{uuid.NewString(), "pk", false} }, false, true},
		"a new key, signed out by hand before":      {func(m *moving) *atNodes { return &atNodes{m.person, "new", false} }, false, true},
		"a stranger's device with a key of its own": {func(*moving) *atNodes { return &atNodes{uuid.NewString(), "other", false} }, true, false},
	} {
		t.Run(what, func(t *testing.T) {
			m := newMoving(t)
			m.device = c.device(m)
			if !c.signedIn {
				if _, err := m.Workstations.RevokeByPeer(t.Context(), m.phone); err != nil {
					t.Fatal(err)
				}
			}
			m.oldEntryEnds("REVOKED")
			m.later()
			if m.follow(); m.device.removed != c.goes || m.signedIn() || m.owed() != 0 {
				t.Errorf("removed: %v, want %v", m.device.removed, c.goes)
			}
		})
	}
	// A machine is no device, so the nodes are not asked about it.
	m := newMoving(t)
	f := peerRevoked(uuid.NewString(), "REPLACED")
	f.Payload = strings.Replace(f.Payload, `"DEVICE"`, `"NODE"`, 1)
	if err := m.revoked.Handle(t.Context(), nil, f); err != nil || m.owed() != 0 {
		t.Errorf("a machine is followed to the nodes: %v", err)
	}
}

// silences are the ways in which the nodes give no answer.
var silences = map[string]func(m *moving){
	"away": func(m *moving) {
		gone := httptest.NewServer(http.NotFoundHandler())
		gone.Close()
		m.restart(gone.URL)
	},
	"no address":      func(m *moving) { m.restart("") },
	"no such path":    func(m *moving) { m.says(404, "404 page not found\n") },
	"another service": func(m *moving) { m.says(404, `{"code":"not-found"}`) },
	"bad gateway":     func(m *moving) { m.says(502, "Bad Gateway") },
	"no database":     func(m *moving) { m.says(503, `{"code":"unavailable","message":"m"}`) },
	"refuse the idp":  func(m *moving) { m.says(403, `{"code":"people-only","message":"m"}`) },
	"not signed in":   func(m *moving) { m.says(401, `{"errors":[{"code":"UNAUTHORIZED"}]}`) },
	"nonsense":        func(m *moving) { m.says(200, "<html>") },
}

// Before the nodes have answered for devices once, no phone can be there: everything is as before them.
func TestNodesThatWereNeverSeenHoldUpNothing(t *testing.T) {
	for what, silence := range silences {
		for _, reason := range []string{"REVOKED", "MOVED"} {
			t.Run(what+" "+reason, func(t *testing.T) {
				m := newMoving(t)
				silence(m)
				m.oldEntryEnds(reason)
				m.later()
				if m.follow(); m.signedIn() || m.owed() != 0 {
					t.Errorf("still signed in, or %d entries wait", m.owed())
				}
				if seen, err := domain.NewNodesMemory(m.Pool).HaveDevices(t.Context()); seen || err != nil {
					t.Errorf("that counts as an answer for devices: %v", err)
				}
			})
		}
	}
}

// Once they have, a removed phone is signed out without them, and is removed there as soon as they are back.
func TestSilentNodesDoNotKeepARemovedPhoneSignedIn(t *testing.T) {
	for what, silence := range silences {
		t.Run(what, func(t *testing.T) {
			m := newMoving(t)
			m.seen()
			m.device = &atNodes{owner: m.person, key: "pk"}
			silence(m)
			m.oldEntryEnds("REVOKED")
			if m.signedIn() {
				t.Error("the lost phone is still signed in")
			}
			if m.follow(); m.owed() != 1 {
				t.Error("the phone is forgotten, and stays connected at the nodes")
			}
			m.restart(m.url)
			m.answer = nil
			m.later()
			if m.follow(); !m.device.removed || m.owed() != 0 {
				t.Error("the nodes are back, and the phone is still there")
			}
		})
	}
}

// A moved phone is not signed out on a guess. It waits alone, and after an hour that is seen.
func TestAMovedPhoneThatWaitsForTheNodesHoldsUpNobody(t *testing.T) {
	m := newMoving(t)
	m.seen()
	waiting := m.phone
	reader := sdkmetric.NewManualReader()
	gauge := func() int64 {
		t.Helper()
		var got metricdata.ResourceMetrics
		if err := reader.Collect(t.Context(), &got); err != nil {
			t.Fatal(err)
		}
		metric := got.ScopeMetrics[0].Metrics[0]
		if metric.Name != connect.MetricUnsettled {
			t.Fatal(metric.Name)
		}
		return metric.Data.(metricdata.Gauge[int64]).DataPoints[0].Value
	}
	if err := m.follower.RegisterGauge(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("test")); err != nil {
		t.Fatal(err)
	}
	m.device = &atNodes{owner: m.person, key: "pk"}
	m.says(503, "")
	m.oldEntryEnds("MOVED")
	if m.follow(); !m.signedIn() || m.owed() != 1 || gauge() != 0 {
		t.Fatal("signed out on a guess, forgotten, or an alarm at once")
	}

	// Another phone is lost meanwhile, and the nodes answer for it alone.
	m.phone = uuid.New()
	other := signIn(t, m.Env, m.Cfg.AndroidClient, "bob", config.AndroidRedirectURI, &m.phone)
	m.oldEntryEnds("REVOKED")
	if _, _, err := m.Workstations.Refresh(t.Context(), m.Cfg.AndroidClient, other); err == nil {
		t.Error("a lost phone waits behind another one")
	}
	m.later()
	calls := 0
	m.answer = func(w http.ResponseWriter, path string) {
		if calls++; strings.HasSuffix(path, waiting.String()) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"code":"unknown-device"}`)
	}
	if m.follow(); m.owed() != 1 || calls != 2 {
		t.Errorf("%d wait after %d calls: one that fails holds up the others", m.owed(), calls)
	}

	if _, err := m.Pool.Exec(t.Context(), `update idp_ended_peer set recorded_at = now() - interval '61 minutes'`); err != nil {
		t.Fatal(err)
	}
	m.says(503, "")
	if m.follow(); gauge() != 1 || !strings.Contains(m.log.String(), "level=ERROR") || !strings.Contains(m.log.String(), waiting.String()) {
		t.Errorf("nobody sees that it waits: %d", gauge())
	}
	m.phone, m.answer = waiting, nil
	if m.follow(); !m.signedIn() || m.owed() != 0 || gauge() != 0 {
		t.Error("the nodes are back: signed out, still waiting, or still an alarm")
	}
}

// A sign-in that ended otherwise needs no answer of the nodes, so its entry does not wait for ever.
func TestAMovedPhoneThatIsSignedOutWaitsForNothing(t *testing.T) {
	m := newMoving(t)
	m.seen()
	m.says(503, "")
	m.oldEntryEnds("MOVED")
	if _, err := m.Workstations.RevokeByPeer(t.Context(), m.phone); err != nil {
		t.Fatal(err)
	}
	if m.follow(); m.owed() != 0 || m.asked != 0 {
		t.Errorf("%d wait, asked %d times", m.owed(), m.asked)
	}
}

// Without the record the phone would stay at the nodes for good: the event has to come again.
func TestWhatCannotBeRecordedStaysOwed(t *testing.T) {
	m := newMoving(t)
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if err := m.revoked.Handle(ended, nil, peerRevoked(m.phone.String(), "REVOKED")); !errors.Is(err, context.Canceled) {
		t.Errorf("the event is settled: %v", err)
	}
	// Recorded as moved and then as removed is removed, also when the first is settled only now.
	for _, reason := range []string{"MOVED", "REVOKED", "MOVED"} {
		m.oldEntryEnds(reason)
	}
	if err := m.Workstations.SettlePeer(t.Context(), domain.EndedPeer{ID: m.phone, Moved: true}); err != nil || m.owed() != 1 {
		t.Errorf("a removal is lost: %v", err)
	}
}

// The access token of a removed phone lives on for 15 minutes, in which it can still register at the nodes.
func TestARemovedPhoneThatRegistersAtTheNodesAfterwardsIsRemovedThere(t *testing.T) {
	m := newMoving(t)
	m.oldEntryEnds("REVOKED")
	if m.follow(); m.owed() != 1 {
		t.Fatal("nobody looks at the nodes again")
	}
	m.device = &atNodes{owner: m.person, key: "pk"}
	if m.follow(); !m.device.removed {
		t.Error("the removed phone came to the nodes and stays")
	}
	// One that ended as moved long ago is looked for 20 minutes from its removal on.
	m = newMoving(t)
	m.oldEntryEnds("MOVED")
	m.later()
	m.oldEntryEnds("REVOKED")
	if m.follow(); m.owed() != 1 {
		t.Error("the time of the removal does not count")
	}
}

// Nodes that were never seen are taken as having no devices. When they are there and refuse, somebody has to see that.
func TestARefusalOfNodesThatWereNeverSeenIsAWarning(t *testing.T) {
	for what, warns := range map[string]bool{"refuse the idp": true, "not signed in": true, "bad gateway": true, "nonsense": true, "no such path": false, "away": false} {
		t.Run(what, func(t *testing.T) {
			m := newMoving(t)
			silences[what](m)
			m.oldEntryEnds("REVOKED")
			m.follow()
			m.follow()
			got, want := strings.Count(m.log.String(), "level=WARN"), 0
			if warns {
				want = 1
			}
			if got != want {
				t.Errorf("%d warnings, want %d: %s", got, want, m.log.String())
			}
		})
	}
}

// hanging is a database that hangs for one device, or for every step of one kind.
type hanging struct {
	*domain.WorkstationCredentials
	peer    uuid.UUID
	step    string
	unbound chan string
}

func (h *hanging) hang(ctx context.Context, step string, peer uuid.UUID) error {
	if step != h.step || peer != h.peer {
		return nil
	}
	if _, bound := ctx.Deadline(); !bound {
		h.unbound <- step
		return errors.New("no timeout")
	}
	<-ctx.Done()
	return ctx.Err()
}

func (h *hanging) UsersOfPeer(ctx context.Context, id uuid.UUID) ([]uuid.UUID, error) {
	if err := h.hang(ctx, "users", id); err != nil {
		return nil, err
	}
	return h.WorkstationCredentials.UsersOfPeer(ctx, id)
}

func (h *hanging) SignedInOn(ctx context.Context, id uuid.UUID) ([]domain.RevokedFamily, error) {
	if err := h.hang(ctx, "signed in", id); err != nil {
		return nil, err
	}
	return h.WorkstationCredentials.SignedInOn(ctx, id)
}

func (h *hanging) RevokeFamilies(ctx context.Context, f []domain.RevokedFamily) ([]domain.RevokedFamily, error) {
	if err := h.hang(ctx, "revoke", h.peer); err != nil {
		return nil, err
	}
	return h.WorkstationCredentials.RevokeFamilies(ctx, f)
}

func (h *hanging) SettlePeer(ctx context.Context, p domain.EndedPeer) error {
	if err := h.hang(ctx, "settle", p.ID); err != nil {
		return err
	}
	return h.WorkstationCredentials.SettlePeer(ctx, p)
}

func TestEveryStepOfTheFollowerEnds(t *testing.T) {
	for step, reason := range map[string]string{"users": "REVOKED", "signed in": "MOVED", "revoke": "MOVED", "settle": "MOVED"} {
		t.Run(step, func(t *testing.T) {
			t.Parallel()
			m := newMoving(t)
			h := &hanging{m.Workstations, m.phone, step, make(chan string, 1)}
			m.follower.Sessions = h
			m.oldEntryEnds(reason)
			began := time.Now()
			m.follow()
			if took := time.Since(began); len(h.unbound) != 0 || took < time.Second || took > 9*time.Second || m.owed() != 1 {
				t.Errorf("without a timeout, never reached or forgotten: %v", took)
			}
		})
	}
}

// Old entries hang, at the nodes or the database, and a phone is removed meanwhile.
func TestANewRemovalDoesNotWaitForOldOnes(t *testing.T) {
	m := newMoving(t)
	m.seen()
	old := m.phone
	stuck, reached := make(chan struct{}), make(chan struct{}, 9)
	hangs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, old.String()) {
			reached <- struct{}{}
			<-stuck
		} else if r.Method == http.MethodDelete {
			reached <- struct{}{}
			reached <- struct{}{}
		}
		_, _ = fmt.Fprintf(w, `{"id":%q,"owner":"o","publicKey":"pk","removedAt":null}`, strings.TrimPrefix(r.URL.Path, "/nodes/api/devices/"))
	}))
	defer hangs.Close()
	defer close(stuck)
	m.restart(hangs.URL)
	m.oldEntryEnds("REVOKED")
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); m.follower.Run(ctx) }()
	defer func() { cancel(); <-done }()
	<-reached
	m.phone = uuid.New()
	m.oldEntryEnds("REVOKED")
	for range 2 {
		select {
		case <-reached:
		case <-time.After(5 * time.Second):
			t.Fatal("the new removal waits for the old one")
		}
	}
}

// The life of an access token is a setting, and a removed phone is looked for longer than that.
func TestARemovedPhoneIsLookedForAsLongAsItsTokenLives(t *testing.T) {
	for _, c := range []struct {
		life, after time.Duration
		still       bool
	}{
		{time.Minute, 19 * time.Minute, true}, {time.Minute, 21 * time.Minute, false},
		{time.Hour, 64 * time.Minute, true}, {time.Hour, 66 * time.Minute, false},
	} {
		t.Run(fmt.Sprint(c.life, c.after), func(t *testing.T) {
			m := newMoving(t)
			cfg := m.Cfg
			cfg.AndroidClient.AccessTokenTTL = c.life
			m.Workstations = domain.NewWorkstationCredentials(m.Pool, cfg, m.Users, m.Tokens)
			m.restart(m.url)
			m.oldEntryEnds("REVOKED")
			if _, err := m.Pool.Exec(t.Context(), `update idp_ended_peer set recorded_at = recorded_at - make_interval(secs => $1)`, c.after.Seconds()); err != nil {
				t.Fatal(err)
			}
			if m.follow(); (m.owed() == 1) != c.still {
				t.Errorf("%d entries", m.owed())
			}
		})
	}
}
