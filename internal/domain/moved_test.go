package domain_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-idp-goservice/internal/config"
	"qits.wohlben.eu/qits-idp-goservice/internal/connect"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

type selfToken struct{}

func (selfToken) Token(context.Context) (string, error) { return "self", nil }

// moving is a person with a phone, the real listeners, and a service of the nodes that answers as handler says.
type moving struct {
	*testkit.Env
	t               *testing.T
	phone           uuid.UUID
	person          string
	refresh, url    string
	nodes           *connect.Nodes
	answer          func(w http.ResponseWriter)
	asked           int
	revoked, remove eventstream.Listener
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
		m.asked++
		if r.URL.Path != "/nodes/api/devices/"+m.phone.String() {
			t.Errorf("the nodes are asked %s %s", r.Method, r.URL)
		}
		m.answer(w)
	}))
	t.Cleanup(srv.Close)
	m.url = srv.URL
	m.restart(m.url)
	return m
}

// restart is another task of the idp, which knows only what the database remembers.
func (m *moving) restart(url string) {
	quiet := slog.New(slog.DiscardHandler)
	m.nodes = connect.NewNodes(url+"/nodes", selfToken{}, domain.NewNodesMemory(m.Pool), quiet)
	m.revoked = domain.PeerRevokedListener(func(ctx context.Context, id uuid.UUID) ([]domain.RevokedFamily, error) {
		ended, _, err := m.Workstations.RevokeByRevokedPeer(ctx, id, m.nodes.Active)
		return ended, err
	}, quiet)
	m.remove = domain.DeviceRemovedListener(m.Workstations.RevokeByDevice, quiet)
}

func (m *moving) says(status int, body string) {
	m.answer = func(w http.ResponseWriter) { w.WriteHeader(status); _, _ = io.WriteString(w, body) }
}

// has makes the phone a device at the nodes.
func (m *moving) has(owner string, removed bool) {
	at := "null"
	if removed {
		at = `"2026-12-28T00:00:00Z"`
	}
	m.says(200, fmt.Sprintf(`{"id":%q,"owner":%q,"publicKey":"K","createdAt":"2026-12-20T00:00:00Z","removedAt":%s}`, m.phone, owner, at))
}

func (m *moving) oldEntryEnds() error {
	return m.revoked.Handle(m.t.Context(), nil, peerRevoked(m.phone.String(), "REVOKED"))
}

func (m *moving) removedAtNodes(owner string) {
	m.t.Helper()
	payload, _ := json.Marshal(map[string]string{"deviceId": m.phone.String(), "owner": owner, "name": "phone", "publicKey": "K", "address": "100.99.0.1", "reason": "removed"})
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

const unknownDevice = `{"code":"unknown-device","message":"no such device"}`

// The trap: a phone moves with the same id, and days later its old entry is revoked.
func TestAMovedPhoneStaysSignedInUntilItIsRemoved(t *testing.T) {
	m := newMoving(t)
	m.has(m.person, false)
	if err := m.oldEntryEnds(); err != nil {
		t.Fatal(err)
	}
	if !m.signedIn() {
		t.Fatal("the phone moved, and its old entry signed it out")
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

// Removing a phone at both, in either order, and one that never moved.
func TestALostPhoneIsSignedOut(t *testing.T) {
	for what, c := range map[string]func(m *moving){
		"it never moved":                     func(m *moving) { m.says(404, unknownDevice) },
		"it was removed at the nodes before": func(m *moving) { m.has(m.person, true) },
		"somebody else registered its id":    func(m *moving) { m.has(uuid.NewString(), false) },
		"nodes from before the devices":      func(m *moving) { m.says(404, "404 page not found\n") },
		"no nodes": func(m *moving) {
			srv := httptest.NewServer(http.NotFoundHandler())
			srv.Close()
			m.restart(srv.URL)
		},
		"no address of nodes": func(m *moving) { m.restart("") },
	} {
		t.Run(what, func(t *testing.T) {
			m := newMoving(t)
			c(m)
			if err := m.oldEntryEnds(); err != nil {
				t.Fatal(err)
			}
			if m.signedIn() {
				t.Error("the lost phone is still signed in")
			}
		})
	}
	t.Run("removed at the nodes while its old entry stays", func(t *testing.T) {
		m := newMoving(t)
		m.removedAtNodes(m.person)
		if m.signedIn() || m.asked != 0 {
			t.Errorf("still signed in, or the nodes were asked %d times", m.asked)
		}
	})
}

// Once the nodes have answered for devices, only their answer ends a sign-in: the event stays owed until then.
func TestWithoutAnAnswerOfTheNodesNobodyIsSignedOut(t *testing.T) {
	m := newMoving(t)
	m.has(m.person, false)
	if err := m.oldEntryEnds(); err != nil { // the answer that is remembered
		t.Fatal(err)
	}
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	url := m.url
	for what, c := range map[string]func(){
		"away":                   func() { m.restart(gone.URL) },
		"set back to before":     func() { m.says(404, "404 page not found\n") },
		"without their database": func() { m.says(503, `{"code":"unavailable","message":"m"}`) },
		"refuse the idp":         func() { m.says(403, `{"code":"people-only","message":"m"}`) },
		"not signed in":          func() { m.says(401, "") },
		"nonsense":               func() { m.says(200, "<html>") },
		"another device":         func() { m.says(200, `{}`) },
	} {
		m.restart(url)
		c()
		if err := m.oldEntryEnds(); err == nil {
			t.Errorf("%s: the event is settled", what)
		}
		if !m.signedIn() {
			t.Fatalf("%s: the phone is signed out on a guess", what)
		}
	}
	// A peer that nobody signed in with does not wait for them.
	if err := m.revoked.Handle(t.Context(), nil, peerRevoked(uuid.NewString(), "REVOKED")); err != nil {
		t.Error(err)
	}
	// They are back, and the event comes again.
	m.restart(url)
	m.says(404, unknownDevice)
	if err := m.oldEntryEnds(); err != nil || m.signedIn() {
		t.Errorf("%v, or the lost phone is still signed in", err)
	}
}
