package connect_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/connect"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

// member is a fake nodes network whose entrance can be off and which can know of devices that never connected.
type member struct {
	testkit.FakeNetwork
	shut      error
	neverSeen bool
}

func (m *member) Open(context.Context) error { return m.shut }
func (m *member) Entries(ctx context.Context, owner uuid.UUID) ([]connect.Entry, error) {
	all, err := m.FakeNetwork.Entries(ctx, owner)
	for i := range all {
		all[i].NeverSeen = m.neverSeen
	}
	return all, err
}

func (m *member) Place(ctx context.Context, d connect.Device) (connect.Network, error) {
	if err := m.Open(ctx); err != nil {
		return nil, err
	}
	here, err := m.Entries(ctx, d.Owner)
	if err != nil {
		return nil, err
	}
	isIt := func(e connect.Entry) bool { return e.PublicKey == d.PublicKey }
	if d.Joined {
		if slices.ContainsFunc(here, isIt) {
			return m, nil
		}
		return nil, connect.ErrRevoked
	}
	for _, e := range here {
		if e.Name != d.Name || isIt(e) {
			continue
		}
		if e.NeverSeen {
			return nil, connect.ErrNameUnused
		}
		return nil, connect.ErrNameTaken
	}
	return m, nil
}

// The link that got "no entrance" on the page is taken to the app, or the page is loaded again: another key.
func TestALinkIsNobodysWhileNoDeviceCanConnect(t *testing.T) {
	b := newBench(t)
	nodes := &member{shut: connect.ErrNoEntrance}
	b.join = connect.NewService(b.RegisterTokens, nodes, origin, quiet())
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
	if len(nodes.Devices()) != 1 {
		t.Errorf("devices %+v, want one at the nodes", nodes.Devices())
	}
}

// An app too old for the nodes leaves a device that never connects. The one after it is told what to do, in a 400: the
// app has a text of its own for name-taken.
func TestADeviceThatNeverConnectedIsNamed(t *testing.T) {
	b := newBench(t)
	alice := b.user("alice")
	nodes := &member{neverSeen: true}
	b.join = connect.NewService(b.RegisterTokens, nodes, origin, quiet())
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
	nodes := &member{shut: connect.ErrNoEntrance}
	nodes.Has(connect.Device{Owner: alice, Name: "pixel-8", PublicKey: wgKey()}, time.Now())
	var said bytes.Buffer
	begin := func() { // as after a restart
		b.join = connect.NewService(b.RegisterTokens, nodes, origin, slog.New(slog.NewTextHandler(&said, nil)))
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
