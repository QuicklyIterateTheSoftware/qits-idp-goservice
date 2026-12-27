package testkit

import (
	"context"
	"sync"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/apigen"
	"qits.wohlben.eu/qits-idp-goservice/internal/connect"
)

// FakeNetwork is a connect.Network in memory: the same owner and key get the same connection.
type FakeNetwork struct {
	mu      sync.Mutex
	devices []FakeDevice
	fail    func(d connect.Device) error
	calls   []string
}

// FakeDevice is one it was asked to connect.
type FakeDevice struct {
	connect.Device
	ID   string
	Gone bool
}

// Fail makes every call ask f first; nil makes it work again. Disconnect asks with owner and key only.
func (n *FakeNetwork) Fail(f func(d connect.Device) error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.fail = f
}

// Devices are all it ever connected, those that are gone included.
func (n *FakeNetwork) Devices() []FakeDevice {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]FakeDevice(nil), n.devices...)
}

// Calls are the calls so far: "connect <key>" and "disconnect <key>".
func (n *FakeNetwork) Calls() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.calls...)
}

func (n *FakeNetwork) refusal(call string, d connect.Device) error {
	n.mu.Lock()
	n.calls = append(n.calls, call+" "+d.PublicKey)
	fail := n.fail
	n.mu.Unlock()
	if fail == nil {
		return nil
	}
	return fail(d) // outside the lock: it may wait
}

func (n *FakeNetwork) Connect(_ context.Context, d connect.Device) (apigen.Connection, error) {
	if err := n.refusal("connect", d); err != nil {
		return apigen.Connection{}, err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	id := ""
	for _, known := range n.devices {
		if known.Owner == d.Owner && known.PublicKey == d.PublicKey {
			if known.Gone {
				return apigen.Connection{}, connect.ErrRevoked
			}
			id = known.ID
		}
	}
	if id == "" {
		id = uuid.NewString()
		n.devices = append(n.devices, FakeDevice{Device: d, ID: id})
	}
	return apigen.Connection{
		Network: "qits-private", ID: id, Address: "10.9.0.7", AddressRange: "10.9.0.0/24", Dns: "10.9.0.1", Domain: "example.test", Mtu: 1420,
		Server: apigen.ConnectionServer{PublicKey: "AAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAc=", Endpoint: "192.0.2.1:51820", AllowedIps: []string{"10.9.0.1/32"}},
	}, nil
}

func (n *FakeNetwork) Disconnect(_ context.Context, owner uuid.UUID, publicKey string) error {
	if err := n.refusal("disconnect", connect.Device{Owner: owner, PublicKey: publicKey}); err != nil {
		return err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for i, d := range n.devices {
		if d.Owner == owner && d.PublicKey == publicKey {
			n.devices[i].Gone = true
		}
	}
	return nil
}
