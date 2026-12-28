package connect_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/apigen"
	"qits.wohlben.eu/qits-idp-goservice/internal/connect"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

// memory is a domain.NodesMemory without a database.
type memory struct {
	have bool
	err  error
}

func (m *memory) HaveDevices(context.Context) (bool, error) { return m.have, m.err }
func (m *memory) SetHaveDevices(context.Context) error {
	if m.err == nil {
		m.have = true
	}
	return m.err
}

// oldEntry is the one entry of qits-network-access, by default none.
type oldEntry struct {
	joined time.Time
	err    error
}

func (e *oldEntry) JoinedAt(context.Context, string, string) (time.Time, error) {
	return e.joined, e.err
}

func nodesAt(t *testing.T, m *memory, h http.HandlerFunc) *connect.Nodes {
	return nodesBeside(t, &oldEntry{}, m, h)
}

func nodesBeside(t *testing.T, old connect.OldEntries, m *memory, h http.HandlerFunc) *connect.Nodes {
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return connect.NewNodes(srv.URL+"/nodes", bearer("self"), m, old, quiet())
}

func TestADeviceIsRegisteredAtTheNodes(t *testing.T) {
	owner := uuid.New()
	n := nodesAt(t, &memory{}, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if r.Header.Get("Authorization") != "Bearer self" {
			t.Error("not asked as the idp")
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /nodes/api/devices":
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			if !reflect.DeepEqual(body, map[string]any{"owner": owner.String(), "name": "a", "publicKey": "K", "managed": true}) {
				t.Errorf("%s", raw)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"d1"}`)
		case "GET /nodes/api/devices/d1/connection":
			_, _ = io.WriteString(w, `{"device":"d1","address":"100.99.0.1","addressRange":"100.99.0.0/24","dns":"10.231.0.1","domain":"example.test","mtu":1280,
				"publicKey":"E","endpoint":"public.box.nodes.example.test:27812","allowedIps":["10.231.0.0/16"],"config":"c"}`)
		default:
			t.Errorf("%s %s", r.Method, r.URL)
		}
	})
	got, err := n.Connect(t.Context(), connect.Device{Owner: owner, Name: "a", PublicKey: "K", Managed: true})
	want := apigen.Connection{Network: "nodes", ID: "d1", Address: "100.99.0.1", AddressRange: "100.99.0.0/24", Dns: "10.231.0.1", Domain: "example.test", Mtu: 1280,
		Server: apigen.ConnectionServer{PublicKey: "E", Endpoint: "public.box.nodes.example.test:27812", AllowedIps: []string{"10.231.0.0/16"}}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%+v %v", got, err)
	}
}

func TestWhatTheNodesRefuse(t *testing.T) {
	known := []error{connect.ErrNameTaken, connect.ErrRevoked, connect.ErrRefused, connect.ErrTooMany}
	for _, c := range []struct {
		status int
		body   string
		want   error
	}{
		{409, `{"code":"name-taken"}`, connect.ErrNameTaken}, {409, `{"code":"key-removed"}`, connect.ErrRevoked}, {409, `{"code":"key-in-use"}`, connect.ErrRefused},
		{409, `{"code":"too-many-devices"}`, connect.ErrTooMany}, {503, `{"code":"network-full"}`, nil}, {404, `404 page not found`, nil}, {500, ``, nil}, {200, `{}`, nil}, {201, `x`, nil},
	} {
		n := nodesAt(t, &memory{}, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(c.status)
			_, _ = io.WriteString(w, c.body)
		})
		_, err := n.Connect(t.Context(), connect.Device{Owner: uuid.New()})
		if err == nil {
			t.Errorf("%d %s is a connection", c.status, c.body)
		}
		for _, k := range known {
			if errors.Is(err, k) != (k == c.want) {
				t.Errorf("%d %s: %v, want %v", c.status, c.body, err, c.want)
			}
		}
	}
}

// While no device can connect none is made: it would have a name, and no connection.
func TestAClosedEntranceMakesNoDevice(t *testing.T) {
	for body, says := range map[string]string{
		`{"node":null,"problem":null}`:                       "the entrance is off",
		`{"node":null,"problem":"box was removed"}`:          "box was removed",
		`{"node":{"id":"n1"},"problem":"no public address"}`: "no public address",
	} {
		old := &testkit.FakeNetwork{}
		nodes := nodesAt(t, &memory{}, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != "/nodes/api/device-entrance" {
				t.Errorf("%s: asked for %s %s", body, r.Method, r.URL)
			}
			_, _ = io.WriteString(w, body)
		})
		_, err := connect.Both(old, nodes, quiet()).Place(t.Context(), connect.Device{Owner: uuid.New(), Name: "a", PublicKey: "K"})
		if !errors.Is(err, connect.ErrNoEntrance) || !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v", body, err)
		}
	}
	// It closed after the device was made: the same answer, and the same key gets the device later.
	n := nodesAt(t, &memory{}, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			_, _ = io.WriteString(w, `{"id":"d1"}`)
		default:
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"code":"no-entrance"}`)
		}
	})
	if _, err := n.Connect(t.Context(), connect.Device{Owner: uuid.New()}); !errors.Is(err, connect.ErrNoEntrance) {
		t.Error(err)
	}
}

func TestADeviceIsRemovedAtTheNodes(t *testing.T) {
	owner, since := uuid.New(), time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var calls []string
	created, status := `"2026-12-01T00:00:01Z"`, http.StatusOK
	old := &oldEntry{}
	n := nodesBeside(t, old, &memory{}, func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.RequestURI())
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, `{"devices":[{"id":"d1","publicKey":"other","createdAt":"2026-12-02T00:00:00Z"},{"id":"d2","publicKey":"K","createdAt":`+created+`}]}`)
			return
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{}`)
	})
	if err := n.Disconnect(t.Context(), owner, "K", since); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(calls, "|"); got != "GET /nodes/api/devices?owner="+owner.String()+"|DELETE /nodes/api/devices/d2" {
		t.Error(got)
	}
	// A phone that moved was made at the nodes when it moved: its old entry says how old it is.
	calls, old.joined = nil, since.Add(-time.Second)
	if err := n.Disconnect(t.Context(), owner, "K", since); err != nil || len(calls) != 1 {
		t.Errorf("a phone from before the token that moved since is removed: %v %v", calls, err)
	}
	calls, old.joined = nil, since
	if err := n.Disconnect(t.Context(), owner, "K", since); err != nil || len(calls) != 2 {
		t.Errorf("a phone of the token that moved since stays: %v %v", calls, err)
	}
	calls, old.err = nil, errors.New("away")
	if n.Disconnect(t.Context(), owner, "K", since) == nil || len(calls) != 1 {
		t.Errorf("a phone whose age nobody knows is settled: %v", calls)
	}
	old.err = nil
	if status = 500; n.Disconnect(t.Context(), owner, "K", since) == nil {
		t.Error("a failed removal is a success")
	}
	status, calls, created = 200, nil, `"2026-11-30T23:59:59Z"`
	if err := n.Disconnect(t.Context(), owner, "K", since); err != nil || len(calls) != 1 {
		t.Errorf("a device from before the token: %v %v", calls, err)
	}
	if created = "null"; n.Disconnect(t.Context(), owner, "K", since) == nil {
		t.Error("a device of an unknown age is a success")
	}
}

func TestTheEntriesOfTheNodes(t *testing.T) {
	n := nodesAt(t, &memory{}, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"devices":[{"name":"a","publicKey":"A","lastSeenAt":null},{"name":"b","publicKey":"B","lastSeenAt":"2026-12-02T00:00:00Z"}]}`)
	})
	got, err := n.Entries(t.Context(), uuid.New())
	if want := []connect.Entry{{Name: "a", PublicKey: "A", NeverSeen: true}, {Name: "b", PublicKey: "B"}}; err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%+v %v", got, err)
	}
}

// A platform without the nodes, or with older ones, has nothing to clean up there. Once they have answered, silence is a failure.
func TestAMissingAnswerOfTheNodes(t *testing.T) {
	owner := uuid.New()
	for what, h := range map[string]http.HandlerFunc{
		"older": http.NotFound,
		"away":  func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
	} {
		if err := nodesAt(t, &memory{}, h).Disconnect(t.Context(), owner, "K", time.Time{}); err != nil {
			t.Errorf("%s, and never seen: %v", what, err)
		}
		if nodesAt(t, &memory{have: true}, h).Disconnect(t.Context(), owner, "K", time.Time{}) == nil {
			t.Errorf("%s after an answer is a success", what)
		}
		if nodesAt(t, &memory{err: errors.New("no database")}, h).Disconnect(t.Context(), owner, "K", time.Time{}) == nil {
			t.Errorf("%s while nobody knows whether they were seen is a success", what)
		}
		ended, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := nodesAt(t, &memory{}, h).Active(ended, uuid.New()); err == nil {
			t.Errorf("%s: a call that this task ended itself is an answer", what)
		}
	}
	m := &memory{}
	if nodesAt(t, m, http.NotFound).Look(t.Context()) || m.have {
		t.Error("older nodes count as seen")
	}
	entrance := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/nodes/api/device-entrance" {
			t.Errorf("asked %s", r.URL)
		}
		_, _ = io.WriteString(w, `{"node":null}`)
	}
	if !nodesAt(t, m, entrance).Look(t.Context()) || !m.have {
		t.Error("the answer is not remembered")
	}
	if nodesAt(t, &memory{err: errors.New("no database")}, entrance).Look(t.Context()) {
		t.Error("what could not be written counts")
	}
}

func TestBothNetworks(t *testing.T) {
	old, nodes := &testkit.FakeNetwork{}, &testkit.FakeNetwork{}
	d := connect.Device{Owner: uuid.New(), Name: "a", PublicKey: "K"}
	both := connect.Both(old, nodes, quiet())
	if to, err := both.Place(t.Context(), d); err != nil || to != connect.Network(nodes) {
		t.Errorf("a new device goes to the nodes only: %v", err)
	}
	both.NewAtNodes = false
	if to, err := both.Place(t.Context(), d); err != nil || to != connect.Network(old) {
		t.Errorf("the switch leads back: %v", err)
	}
	old.Has(d, time.Now())
	nodes.Has(d, time.Now())
	// A removal asks both, also when one fails, and is done only when both did it.
	for _, failing := range []*testkit.FakeNetwork{old, nodes} {
		failing.Fail(func(connect.Device) error { return errors.New("away") })
		if both.Disconnect(t.Context(), d.Owner, d.PublicKey, time.Time{}) == nil {
			t.Error("half a removal is a success")
		}
		failing.Fail(nil)
	}
	if !old.Devices()[0].Gone || !nodes.Devices()[0].Gone {
		t.Error("the device is still there")
	}
}

// qits-bootstrap installs no nodes. The first person of such a platform gets in by the old network, and nobody of another one.
func TestAPlatformWithoutNodesConnectsItsFirstDevice(t *testing.T) {
	d := connect.Device{Owner: uuid.New(), Name: "a", PublicKey: "K"}
	for what, h := range map[string]http.HandlerFunc{
		"no such path": http.NotFound,
		"a proxy":      func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) },
		"nobody":       func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
	} {
		for _, c := range []struct {
			memory memory
			old    bool
		}{{memory{}, true}, {memory{have: true}, false}, {memory{err: errors.New("no database")}, false}} {
			old := &testkit.FakeNetwork{}
			to, err := connect.Both(old, nodesAt(t, &c.memory, h), quiet()).Place(t.Context(), d)
			if (to == connect.Network(old)) != c.old || (err == nil) != c.old || errors.Is(err, connect.ErrNoEntrance) {
				t.Errorf("%s, memory %+v: %v, to the old network: want %v", what, c.memory, err, c.old)
			}
		}
	}
}

// What shows that the nodes know devices, and what every proxy, sign-in or older service says as well.
func TestWhatCountsAsAnAnswerForDevices(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
		counts bool
	}{
		{200, `{"node":null}`, true}, {404, `{"code":"unknown-device"}`, true},
		{404, `{"code":"not-found"}`, false}, {400, `{"code":"invalid-request"}`, false}, {403, `{"code":"people-only"}`, false},
		{409, `{"code":"name-taken"}`, false}, {404, "404 page not found\n", false}, {200, "<html>", false}, {502, `{"code":"unknown-device"}`, false},
	} {
		m := &memory{}
		if got := nodesAt(t, m, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(c.status)
			_, _ = io.WriteString(w, c.body)
		}).Look(t.Context()); got != c.counts || m.have != c.counts {
			t.Errorf("%d %s counts: %v", c.status, c.body, got)
		}
	}
}
