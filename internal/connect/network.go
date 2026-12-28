// Package connect connects a device to the private network for the holder of a
// register token (qits-5479), on the private page and, while a token is open,
// on the public host.
//
//   - Network: the only place that knows which service keeps the devices.
//   - Service: the join itself.
//   - Site: the page and the redeem over HTTP, and Public, all that the internet
//     can reach of the idp.
//   - Door: connects Public to the public ingress while a token is open.
//   - Sweeper: disconnects the devices whose token ended for nothing.
//
// It must never import internal/httpapi: nothing of the sign-in service may get
// into the public handler (TestThePublicSideKnowsNothingOfTheIdp).
package connect

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/apigen"
)

// Network connects devices. Behind it are qits-network-access and, since qits-5348, the service of the nodes.
type Network interface {
	// Connect connects d. The same owner and key again get the same connection.
	Connect(ctx context.Context, d Device) (apigen.Connection, error)
	// Disconnect ends the connection of owner's device, unless it was made before since: then it is not
	// the token's. A zero since ends it whenever it was made. One that is not there is a success.
	Disconnect(ctx context.Context, owner uuid.UUID, publicKey string, since time.Time) error
}

// Device is what a network has to know.
type Device struct {
	Owner           uuid.UUID
	Name, PublicKey string
	// Managed: the device keeps its config current itself, as the qits app does.
	Managed bool
}

// What Connect refuses. After any other error the outcome is unknown: the device asks again.
var (
	ErrNameTaken = errors.New("the owner has a device of that name")
	ErrRevoked   = errors.New("the device was removed")
	ErrRefused   = errors.New("the network does not take the device")
	ErrTooMany   = errors.New("the owner has as many devices as one person can have")
)

// newDevicesAtNodes says where a new device goes. false: to qits-network-access, until the qits app that people have
// knows the nodes. It is here and no setting of the deployment, so that a change is reviewed and released.
const newDevicesAtNodes = false

// Networks are both networks as one, while devices move from the old one to the nodes.
type Networks struct {
	Old, Nodes Network
	// NewAtNodes is newDevicesAtNodes but in tests.
	NewAtNodes bool
}

// Both are the two networks as the platform uses them.
func Both(old, nodes Network) *Networks {
	return &Networks{Old: old, Nodes: nodes, NewAtNodes: newDevicesAtNodes}
}

func (n *Networks) Connect(ctx context.Context, d Device) (apigen.Connection, error) {
	if n.NewAtNodes {
		return n.Nodes.Connect(ctx, d)
	}
	return n.Old.Connect(ctx, d)
}

// Disconnect asks both, also when one of them fails: a device can be in both.
func (n *Networks) Disconnect(ctx context.Context, owner uuid.UUID, publicKey string, since time.Time) error {
	return errors.Join(n.Old.Disconnect(ctx, owner, publicKey, since), n.Nodes.Disconnect(ctx, owner, publicKey, since))
}
