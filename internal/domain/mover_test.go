package domain_test

import (
	"encoding/json"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-idp-goservice/internal/config"
	"qits.wohlben.eu/qits-idp-goservice/internal/connect"
	"qits.wohlben.eu/qits-idp-goservice/internal/contracts/foreign/nodescontrol"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	networkaccessgoldenmasters "qits.wohlben.eu/qits-network-access-golden-masters"
)

// inBoth is a phone in both networks, which answer as they were recorded, and the clean-up of its old entry. The end of
// the entry goes the whole way: the recorded event, the real listener and the real follower.
type inBoth struct {
	*moving
	mover    *connect.Mover
	now      time.Time
	old      map[string]any // the entry at qits-network-access, and the event of its end
	event    map[string]any
	node     map[string]any // the device at the nodes
	entrance map[string]any
	refuse   string   // the path that gets a 503
	ended    []string // the calls that change something
}

func recorded(t *testing.T, files fs.FS, file string, out any) {
	t.Helper()
	raw, err := fs.ReadFile(files, "golden-masters/"+file)
	if err == nil {
		err = json.Unmarshal(raw, out)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func newInBoth(t *testing.T) *inBoth {
	b := &inBoth{moving: newMoving(t), now: time.Now().UTC().Truncate(time.Second)}
	const old, device = "a-device-peer-behind-an-announced-private-edge/", "a-device-of-a-person-asked-by-a-service/"
	var peers []map[string]any
	recorded(t, networkaccessgoldenmasters.FS, old+"getPeers.json", &peers)
	recorded(t, networkaccessgoldenmasters.FS, old+"endMovedPeer.PeerRevoked.json", &b.event)
	recorded(t, nodescontrol.FS, device+"getDevice.json", &b.node)
	recorded(t, nodescontrol.FS, "an-entrance-for-devices-asked-by-the-person/getDeviceEntrance.json", &b.entrance)
	b.old = peers[0]
	id := b.phone.String()
	maps.Copy(b.old, map[string]any{"id": id, "ownerUserId": b.person})
	b.event["peerId"] = id
	maps.Copy(b.node, map[string]any{"id": id, "owner": b.person, "publicKey": b.old["publicKey"], "createdAt": b.now.Add(-48 * time.Hour)})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			b.ended = append(b.ended, r.Method+" "+r.URL.Path)
		}
		if b.refuse != "" && strings.HasSuffix(r.URL.Path, b.refuse) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var answer any
		switch r.Method + " " + r.URL.RequestURI() {
		case "GET /network-access/api/peers?kind=DEVICE&status=ACTIVE":
			answer = []any{b.old}
			if b.old["status"] != "ACTIVE" {
				answer = []any{}
			}
		case "POST /network-access/api/peers/" + id + "/moved":
			b.old["status"], answer = "REVOKED", b.old
		case "GET /nodes/api/devices/" + id:
			answer = b.node
		case "GET /nodes/api/device-entrance":
			answer = b.entrance
		default:
			if r.Method != http.MethodGet {
				t.Errorf("asked %s %s", r.Method, r.URL)
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"code":"unknown-device","message":"no such device"}`)
			return
		}
		_ = json.NewEncoder(w).Encode(answer)
	}))
	t.Cleanup(srv.Close)
	b.url = srv.URL
	b.restart(b.url)
	return b
}

func (b *inBoth) restart(url string) {
	b.moving.restart(url)
	log := slog.New(slog.NewTextHandler(&b.log, nil))
	old := connect.NewNetworkAccess(url+"/network-access", selfToken{})
	b.mover = &connect.Mover{Sessions: b.Workstations, Old: old, Log: log, Now: func() time.Time { return b.now },
		Nodes: connect.NewNodes(url+"/nodes", selfToken{}, domain.NewNodesMemory(b.Pool), old, log)}
}

// used is the phone answering the nodes after a while, and a look at it a minute later. It says whether the old entry ended.
func (b *inBoth) used(after time.Duration) bool {
	b.t.Helper()
	b.now = b.now.Add(after)
	b.node["lastSeenAt"] = b.now
	return b.later(time.Minute)
}

// later is a look at the phone after a while in which it was silent at the nodes.
func (b *inBoth) later(after time.Duration) bool {
	b.t.Helper()
	b.now = b.now.Add(after)
	b.mover.Look(b.t.Context())
	return len(b.ended) != 0
}

func TestTheOldEntryOfAPhoneThatMovedEndsAndThePhoneStays(t *testing.T) {
	b := newInBoth(t)
	if b.later(0) || b.used(0) || b.used(time.Hour) { // at first the nodes have never seen it
		t.Fatal("the phone may have gone back to the old network, and its entry there ended")
	}
	if !b.used(time.Hour) {
		t.Fatalf("the old entry stays: %s", b.log.String())
	}
	if want := "POST /network-access/api/peers/" + b.phone.String() + "/moved"; len(b.ended) != 1 || b.ended[0] != want {
		t.Fatalf("%v, want only %s", b.ended, want)
	}
	payload, _ := json.Marshal(b.event)
	if err := b.revoked.Handle(t.Context(), nil, eventstream.Frame{ID: uuid.NewString(), Name: domain.PeerRevokedName, Payload: string(payload)}); err != nil {
		t.Fatal(err)
	}
	b.follow()
	b.moving.later()
	b.follow()
	if !b.signedIn() || len(b.ended) != 1 || b.owed() != 0 {
		t.Errorf("the phone is signed out, or something else ended: %v", b.ended)
	}
	if b.used(time.Hour); len(b.ended) != 1 || strings.Contains(b.log.String(), "level=WARN") || strings.Contains(b.log.String(), "level=ERROR") {
		t.Errorf("not at rest: %v %s", b.ended, b.log.String())
	}
}

// Each of these alone keeps the old entry, however much the phone is used.
func TestWhichOldEntriesStay(t *testing.T) {
	for what, c := range map[string]func(b *inBoth){
		"another key at the nodes": func(b *inBoth) { b.node["publicKey"] = "other" },
		"another owner there":      func(b *inBoth) { b.node["owner"] = uuid.NewString() },
		"another id there":         func(b *inBoth) { b.node["id"] = uuid.NewString() },
		"removed there":            func(b *inBoth) { b.node["removedAt"] = b.now },
		"there for a few hours":    func(b *inBoth) { b.node["createdAt"] = b.now.Add(-20 * time.Hour) },
		"there since nobody knows": func(b *inBoth) { delete(b.node, "createdAt") },
		"somebody else is signed in too": func(b *inBoth) {
			signIn(b.t, b.Env, b.Cfg.AndroidClient, "bob", config.AndroidRedirectURI, &b.phone)
		},
		"a computer, with no sign-in of the app": func(b *inBoth) {
			if _, err := b.Workstations.RevokeByPeer(b.t.Context(), b.phone); err != nil {
				b.t.Fatal(err)
			}
		},
		"the entrance is off":   func(b *inBoth) { b.entrance["node"] = nil },
		"its node is unfit":     func(b *inBoth) { b.entrance["problem"] = "no public address" },
		"the entrance unknown":  func(b *inBoth) { b.refuse = "/device-entrance" },
		"the nodes are silent":  func(b *inBoth) { b.refuse = b.phone.String() },
		"no word of the others": func(b *inBoth) { b.refuse = "/peers" },
	} {
		t.Run(what, func(t *testing.T) {
			b := newInBoth(t)
			c(b)
			for range 6 {
				if b.used(30 * time.Minute) {
					t.Fatalf("it ended: %v", b.ended)
				}
			}
		})
	}
}

// The app goes back by itself when the nodes are silent, and tries them again after a day: one handshake then.
func TestAPhoneThatWentBackKeepsItsOldEntry(t *testing.T) {
	b := newInBoth(t)
	b.used(0)
	b.used(time.Hour)
	for range 4 {
		if b.later(12*time.Hour) || b.used(12*time.Hour+3*time.Minute) {
			t.Fatal("a phone in the old network lost it by a try of the nodes")
		}
	}
	// It uses the nodes again. One use that lasts some minutes is one.
	if b.used(2*time.Minute) || b.used(2*time.Minute) || b.used(time.Hour) {
		t.Fatal("too few uses")
	}
	if !b.used(time.Hour) {
		t.Error("the phone came to stay, and its old entry does not end")
	}
	// Used enough, but not now: it may have gone back since.
	b = newInBoth(t)
	b.node["createdAt"] = b.now.Add(-22 * time.Hour)
	for range 3 {
		b.used(20 * time.Minute)
	}
	if b.later(4 * time.Hour) {
		t.Error("the phone was not seen for hours")
	}
	if !b.used(time.Minute) {
		t.Error("it is seen again")
	}
}

// A service that is silent or refuses is asked again, with one line in the log.
func TestTheEndOfAnOldEntryIsTriedAgain(t *testing.T) {
	for _, refuse := range []string{"/peers", "/moved", "/device-entrance"} {
		t.Run(refuse, func(t *testing.T) {
			b := newInBoth(t)
			b.used(0)
			b.used(20 * time.Minute)
			b.refuse = refuse
			for range 4 {
				b.used(20 * time.Minute)
			}
			if got := strings.Count(b.log.String(), "level=WARN"); got != 1 || b.old["status"] != "ACTIVE" {
				t.Errorf("%d lines, want 1: %s", got, b.log.String())
			}
			if b.refuse = ""; !b.used(20*time.Minute) || b.old["status"] != "REVOKED" {
				t.Error("it is not tried again")
			}
		})
	}
}
