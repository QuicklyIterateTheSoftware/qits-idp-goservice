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

func networkAccess(t *testing.T, h http.HandlerFunc) *connect.NetworkAccess {
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return connect.NewNetworkAccess(srv.URL+"/network-access", bearer("self"))
}

const tunnel = `{"peerId":"p1","tunnelIp":"10.9.0.7","edge":{"publicKey":"E","publicAddress":"192.0.2.1","listenPort":51820,"dnsAddress":"10.9.0.1",
	"tunnelCidr":"10.9.0.0/24","mtu":1420,"domain":"example.test","routedCidrs":["10.10.0.0/16"]}}`

func TestADeviceIsEnrolledAtNetworkAccess(t *testing.T) {
	owner := uuid.New()
	n := networkAccess(t, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]string
		_ = json.Unmarshal(raw, &body)
		if r.Method+" "+r.URL.Path != "POST /network-access/api/enrollments" || r.Header.Get("Authorization") != "Bearer self" ||
			!reflect.DeepEqual(body, map[string]string{"ownerUserId": owner.String(), "name": "a", "publicKey": "K", "management": "CLIENT"}) {
			t.Errorf("%s %s %s", r.Method, r.URL, raw)
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, tunnel)
	})
	got, err := n.Connect(t.Context(), connect.Device{Owner: owner, Name: "a", PublicKey: "K", Managed: true})
	want := apigen.Connection{Network: "qits-private", ID: "p1", Address: "10.9.0.7", AddressRange: "10.9.0.0/24", Dns: "10.9.0.1", Domain: "example.test", Mtu: 1420,
		Server: apigen.ConnectionServer{PublicKey: "E", Endpoint: "192.0.2.1:51820", AllowedIps: []string{"10.9.0.1/32", "10.10.0.0/16"}}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%+v %v", got, err)
	}
}

func TestWhatNetworkAccessRefuses(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
		want   error
	}{
		{409, `{"error":"name-taken"}`, connect.ErrNameTaken}, {409, `{"error":"revoked"}`, connect.ErrRevoked}, {409, `{"error":"key-taken"}`, connect.ErrRefused},
		{409, `{"error":"full"}`, nil}, {409, `x`, nil}, {503, `{"error":"no-edge"}`, nil}, {400, `{"error":"name-taken"}`, nil}, {403, ``, nil}, {500, ``, nil},
		{201, `{}`, nil}, {201, `x`, nil}, {200, tunnel, nil},
	} {
		n := networkAccess(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(c.status)
			_, _ = io.WriteString(w, c.body)
		})
		_, err := n.Connect(t.Context(), connect.Device{Owner: uuid.New()})
		known := errors.Is(err, connect.ErrNameTaken) || errors.Is(err, connect.ErrRevoked) || errors.Is(err, connect.ErrRefused)
		if err == nil || (c.want != nil && !errors.Is(err, c.want)) || (c.want == nil && known) {
			t.Errorf("%d %s: %v, want %v", c.status, c.body, err, c.want)
		}
	}
}

func TestADeviceIsRevokedAtNetworkAccess(t *testing.T) {
	owner, since := uuid.New(), time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var calls []string
	created := "2026-12-01T00:00:01Z"
	revoke := http.StatusOK
	n := networkAccess(t, func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.RequestURI())
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, `[{"id":"p1","publicKey":"other","createdAt":"2026-12-02T00:00:00Z"},{"id":"p2","publicKey":"K","createdAt":"`+created+`"}]`)
			return
		}
		w.WriteHeader(revoke)
	})
	if err := n.Disconnect(t.Context(), owner, "K", since); err != nil {
		t.Fatal(err)
	}
	want := "GET /network-access/api/peers?kind=DEVICE&status=ACTIVE&owner=" + owner.String() + "|POST /network-access/api/peers/p2/revoke"
	if got := strings.Join(calls, "|"); got != want {
		t.Errorf("calls %s", got)
	}
	if calls = nil; n.Disconnect(t.Context(), owner, "gone", since) != nil || len(calls) != 1 {
		t.Errorf("a device that is not there: %v", calls)
	}
	if revoke = http.StatusInternalServerError; n.Disconnect(t.Context(), owner, "K", since) == nil {
		t.Error("a failed revoke is a success")
	}
	revoke, calls, created = http.StatusOK, nil, "2026-11-30T23:59:59Z"
	if err := n.Disconnect(t.Context(), owner, "K", since); err != nil || len(calls) != 1 {
		t.Errorf("a device from before the token: %v %v", calls, err)
	}
	created = "0001-01-01T00:00:00Z"
	if n.Disconnect(t.Context(), owner, "K", since) == nil {
		t.Error("a device of an unknown age is a success")
	}
	revoke, calls = http.StatusOK, nil
	if err := n.Disconnect(t.Context(), owner, "K", time.Time{}); err != nil || len(calls) != 2 {
		t.Errorf("whenever it was made: %v %v", calls, err)
	}
	away := connect.NewNetworkAccess("", bearer("self"))
	if away.Disconnect(t.Context(), owner, "K", since) == nil {
		t.Error("no address is a success")
	}
}

func TestTheEntriesOfNetworkAccess(t *testing.T) {
	owner := uuid.New()
	n := networkAccess(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != "/network-access/api/peers?kind=DEVICE&status=ACTIVE&owner="+owner.String() {
			t.Errorf("asked %s", r.URL)
		}
		_, _ = io.WriteString(w, `[{"name":"a","publicKey":"A","status":"ACTIVE"}]`)
	})
	got, err := n.Entries(t.Context(), owner)
	if want := []connect.Entry{{Name: "a", PublicKey: "A"}}; err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%+v %v", got, err)
	}
}

func TestWhenADeviceJoinedNetworkAccess(t *testing.T) {
	at := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	for what, c := range map[string]struct {
		status int
		body   string
		want   time.Time
		fails  bool
	}{
		"an entry that ended":   {200, `{"id":"p1","publicKey":"K","createdAt":"2026-11-01T00:00:00Z","status":"REVOKED"}`, at, false},
		"never there":           {404, `{"message":"no peer p1"}`, time.Time{}, false},
		"another key":           {200, `{"id":"p1","publicKey":"other","createdAt":"2026-11-01T00:00:00Z"}`, time.Time{}, false},
		"no such path":          {404, "404 page not found\n", time.Time{}, true},
		"away":                  {503, `{"message":"m"}`, time.Time{}, true},
		"an entry without time": {200, `{"id":"p1","publicKey":"K"}`, time.Time{}, true},
	} {
		n := networkAccess(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method+" "+r.URL.Path != "GET /network-access/api/peers/p1" {
				t.Errorf("%s %s", r.Method, r.URL)
			}
			w.WriteHeader(c.status)
			_, _ = io.WriteString(w, c.body)
		})
		if got, err := n.JoinedAt(t.Context(), "p1", "K"); !got.Equal(c.want) || (err != nil) != c.fails {
			t.Errorf("%s: %v %v", what, got, err)
		}
	}
}
