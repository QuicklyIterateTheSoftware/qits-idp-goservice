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

func nodesAt(t *testing.T, m *memory, h http.HandlerFunc) *connect.Nodes {
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return connect.NewNodes(srv.URL+"/nodes", bearer("self"), m, quiet())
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

func TestADeviceIsRemovedAtTheNodes(t *testing.T) {
	owner, since := uuid.New(), time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var calls []string
	created, status := `"2026-12-01T00:00:01Z"`, http.StatusOK
	n := nodesAt(t, &memory{}, func(w http.ResponseWriter, r *http.Request) {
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
	both := connect.Both(old, nodes)
	if _, err := both.Connect(t.Context(), d); err != nil || len(old.Devices()) != 1 || len(nodes.Devices()) != 0 {
		t.Errorf("a new device goes to the old network for now: %v %v", err, nodes.Devices())
	}
	both.NewAtNodes = true
	if _, err := both.Connect(t.Context(), d); err != nil || len(nodes.Devices()) != 1 {
		t.Errorf("a new device goes to the nodes: %v", err)
	}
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
