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
)

type bearer string

func (b bearer) Token(context.Context) (string, error) { return string(b), nil }

func nodesAt(t *testing.T, h http.HandlerFunc) *connect.Nodes {
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return connect.NewNodes(srv.URL+"/nodes", bearer("self"), quiet())
}

func TestADeviceIsRegisteredAtTheNodes(t *testing.T) {
	owner := uuid.New()
	n := nodesAt(t, func(w http.ResponseWriter, r *http.Request) {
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
		n := nodesAt(t, func(w http.ResponseWriter, _ *http.Request) {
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
		nodes := nodesAt(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != "/nodes/api/device-entrance" {
				t.Errorf("%s: asked for %s %s", body, r.Method, r.URL)
			}
			_, _ = io.WriteString(w, body)
		})
		_, err := nodes.Place(t.Context(), connect.Device{Owner: uuid.New(), Name: "a", PublicKey: "K"})
		if !errors.Is(err, connect.ErrNoEntrance) || !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v", body, err)
		}
	}
	// It closed after the device was made: the same answer, and the same key gets the device later.
	n := nodesAt(t, func(w http.ResponseWriter, r *http.Request) {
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
	n := nodesAt(t, func(w http.ResponseWriter, r *http.Request) {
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

func TestTheEntriesOfTheNodes(t *testing.T) {
	n := nodesAt(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"devices":[{"name":"a","publicKey":"A","lastSeenAt":null},{"name":"b","publicKey":"B","lastSeenAt":"2026-12-02T00:00:00Z"}]}`)
	})
	got, err := n.Entries(t.Context(), uuid.New())
	if want := []connect.Entry{{Name: "a", PublicKey: "A", NeverSeen: true}, {Name: "b", PublicKey: "B"}}; err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%+v %v", got, err)
	}
}
