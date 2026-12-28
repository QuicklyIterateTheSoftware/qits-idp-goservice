package connect_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/connect"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

// member is a network whose entrance can be off, and which can hang or know of devices that never connected.
type member struct {
	testkit.FakeNetwork
	shut      error
	hangs     bool
	silent    error
	neverSeen bool
}

func (m *member) Open(context.Context) error { return m.shut }
func (m *member) Entries(ctx context.Context, owner uuid.UUID) ([]connect.Entry, error) {
	if m.hangs {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if m.silent != nil {
		return nil, m.silent
	}
	all, err := m.FakeNetwork.Entries(ctx, owner)
	for i := range all {
		all[i].NeverSeen = m.neverSeen
	}
	return all, err
}

// on makes the join use both networks, as the platform does.
func (b *bench) on(old, nodes *member) {
	b.join = connect.NewService(b.RegisterTokens, connect.Both(old, nodes, quiet()), origin, quiet())
}

// The link that got "no entrance" on the page is taken to the app, or the page is loaded again: another key.
func TestALinkIsNobodysWhileNoDeviceCanConnect(t *testing.T) {
	b := newBench(t)
	old, nodes := &member{}, &member{shut: connect.ErrNoEntrance}
	b.on(old, nodes)
	m := b.invitation()
	b.joins(m.Token, wgKey(), "no-entrance")
	b.joins(m.Token+"x", wgKey(), "token-refused") // and no word of the entrance
	b.joins(m.Token, wgKey(), "no-entrance")
	nodes.shut = errors.New("away")
	b.joins(m.Token, wgKey(), "try-again")
	nodes.shut = nil
	key := wgKey()
	b.joins(m.Token, key, "")
	b.joins(m.Token, key, "")
	b.joins(m.Token, wgKey(), "used-by-another-device")
	nodes.shut = connect.ErrNoEntrance
	b.joins(m.Token, wgKey(), "used-by-another-device")
	if len(nodes.Devices()) != 1 || len(old.Devices()) != 0 {
		t.Errorf("devices %+v and %+v, want one at the nodes", nodes.Devices(), old.Devices())
	}
}

// A phone at the old network could never move to the nodes if another device had its name there.
func TestANameCountsInBothNetworks(t *testing.T) {
	b := newBench(t)
	alice, bob := b.user("alice"), b.user("bob")
	old, nodes := &member{}, &member{}
	b.on(old, nodes)
	old.Has(connect.Device{Owner: alice, Name: "pixel-8", PublicKey: wgKey()}, time.Now())
	m, key := b.device(alice), wgKey()
	b.joins(m.Token, key, "name-taken")
	b.joins(b.device(bob).Token, wgKey(), "") // his own
	other := ask(m.Token, key)
	other.Name = "pixel-9"
	if _, err := b.join.Redeem(t.Context(), other); err != nil {
		t.Errorf("another name: %v", err)
	}
	b.joins(m.Token, key, "") // it is there already, and keeps its name

	// The same key is the same device, and a removed one has no name.
	moving := wgKey()
	old.Has(connect.Device{Owner: bob, Name: "tablet", PublicKey: moving}, time.Now())
	networks := connect.Both(old, nodes, quiet())
	if _, err := networks.Place(t.Context(), connect.Device{Owner: bob, Name: "tablet", PublicKey: moving}); err != nil {
		t.Error(err)
	}
	if err := old.Disconnect(t.Context(), bob, moving, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if to, err := networks.Place(t.Context(), connect.Device{Owner: bob, Name: "tablet", PublicKey: wgKey()}); err != nil || to != connect.Network(nodes) {
		t.Error(err)
	}
}

func TestASilentOldNetworkBlocksNobody(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		nodes, began := &member{}, time.Now()
		to, err := connect.Both(&member{hangs: true}, nodes, quiet()).Place(t.Context(), connect.Device{Owner: uuid.New(), Name: "a", PublicKey: "K", Asked: true})
		if err != nil || to != connect.Network(nodes) || time.Since(began) > 5*time.Second {
			t.Errorf("%v after %s", err, time.Since(began))
		}
	})
}

// The release of the switch comes between a join and its repeat.
func TestAJoinFromBeforeTheSwitchStaysOneDevice(t *testing.T) {
	b := newBench(t)
	old, nodes := &member{}, &member{}
	before := connect.Both(old, nodes, quiet())
	before.NewAtNodes = false
	m, key := b.invitation(), wgKey()
	first, err := connect.NewService(b.RegisterTokens, before, origin, quiet()).Redeem(t.Context(), ask(m.Token, key))
	if err != nil {
		t.Fatal(err)
	}
	b.on(old, nodes)
	nodes.shut = connect.ErrNoEntrance // it needs none
	if again := b.joins(m.Token, key, ""); again.Connection.ID != first.Connection.ID || len(old.Devices()) != 1 || len(nodes.Devices()) != 0 {
		t.Errorf("devices %+v and %+v", old.Devices(), nodes.Devices())
	}
	nodes.shut = nil
	if err := old.Disconnect(t.Context(), old.Devices()[0].Owner, key, time.Time{}); err != nil {
		t.Fatal(err)
	}
	b.joins(m.Token, key, "revoked") // removed: it does not come back by the nodes
	old.silent = errors.New("away")
	b.joins(m.Token, key, "try-again") // it may be there
	if len(nodes.Devices()) != 0 {
		t.Error("a second entry")
	}
}

// An app too old for the nodes leaves a device that never connects. The one after it is told what to do, in a 400: the
// app has a text of its own for name-taken.
func TestADeviceThatNeverConnectedIsNamed(t *testing.T) {
	b := newBench(t)
	alice := b.user("alice")
	old, nodes := &member{}, &member{neverSeen: true}
	b.on(old, nodes)
	first, key := b.device(alice), wgKey()
	b.joins(first.Token, key, "")
	var said *connect.Refusal
	_, err := b.join.Redeem(t.Context(), ask(b.device(alice).Token, wgKey()))
	if !errors.As(err, &said) || said.Status != http.StatusBadRequest || said.Code != "name-unused" {
		t.Errorf("%v", err)
	}
	b.joins(first.Token, key, "") // the link of the first try
	nodes.neverSeen = false
	b.joins(b.device(alice).Token, wgKey(), "name-taken")
}

// The holder of a link learns the names of the person's devices one by one, so the link ends after some.
func TestALinkIsNotForTryingNames(t *testing.T) {
	b := newBench(t)
	alice := b.user("alice")
	old, nodes := &member{}, &member{shut: connect.ErrNoEntrance}
	old.Has(connect.Device{Owner: alice, Name: "pixel-8", PublicKey: wgKey()}, time.Now())
	var said bytes.Buffer
	begin := func() { // as after a restart
		b.join = connect.NewService(b.RegisterTokens, connect.Both(old, nodes, quiet()), origin, slog.New(slog.NewTextHandler(&said, nil)))
	}
	begin()
	joined, key := b.device(alice), wgKey()
	free := ask(joined.Token, key)
	free.Name = "free"
	nodes.shut = nil
	if _, err := b.join.Redeem(t.Context(), free); err != nil {
		t.Fatal(err)
	}
	m := b.device(alice)
	nodes.shut = connect.ErrNoEntrance
	for range 10 {
		b.joins(m.Token, wgKey(), "no-entrance")
	}
	nodes.shut = nil
	begin()
	for range 10 {
		b.joins(m.Token, wgKey(), "name-taken")
	}
	free = ask(m.Token, wgKey())
	for range 3 {
		b.joins(m.Token, wgKey(), "token-refused")
		free.Name = "not-taken"
		if _, err := b.join.Redeem(t.Context(), free); code(err) != "token-refused" {
			t.Errorf("a free name: %v", err)
		}
	}
	if n := strings.Count(said.String(), "refused too often"); n != 1 {
		t.Errorf("said %d times", n)
	}
	b.joins(b.device(alice).Token, wgKey(), "name-taken") // a new link begins anew
	for range 25 {
		b.joins(joined.Token, key, "") // a repeat is no refusal
	}
	nodes.shut = connect.ErrNoEntrance
	for range 25 {
		b.joins(joined.Token, key, "no-entrance")
	}
	nodes.shut = nil
	b.joins(joined.Token, key, "")
}
