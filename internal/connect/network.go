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
//   - Follower and Mover: the end of an old entry while phones move to the nodes.
//
// It must never import internal/httpapi: nothing of the sign-in service may get
// into the public handler (TestThePublicSideKnowsNothingOfTheIdp).
package connect

import (
	"context"
	"errors"
	"log/slog"
	"slices"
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
	// Asked: this device asked with its token before, so a network may have it already. Joined: it got its connection.
	Asked, Joined bool
}

// Member is a network as Networks needs it.
type Member interface {
	Network
	// Open is an error while no new device can connect.
	Open(ctx context.Context) error
	// Entries are the devices of owner that were not removed.
	Entries(ctx context.Context, owner uuid.UUID) ([]Entry, error)
}

// Entry is a device that a network has.
type Entry struct {
	Name, PublicKey string
	// NeverSeen: it never connected. False when the network does not know.
	NeverSeen bool
}

// What Connect refuses. After any other error the outcome is unknown: the device asks again.
var (
	ErrNameTaken = errors.New("the owner has a device of that name")
	ErrRevoked   = errors.New("the device was removed")
	ErrRefused   = errors.New("the network does not take the device")
	ErrTooMany   = errors.New("the owner has as many devices as one person can have")
	// ErrNoEntrance: no device can connect now, until an admin does something about it.
	ErrNoEntrance = errors.New("the nodes let no device in")
	// ErrNameUnused: the owner has a device of that name that never connected, as an app too old for the nodes leaves it.
	ErrNameUnused = errors.New("the owner has a device of that name that never connected")
)

// newDevicesAtNodes says where a new device goes. false: to qits-network-access. It is here and no setting of the
// deployment, so that a change is reviewed and released.
const newDevicesAtNodes = true

// Networks are both networks as one, while devices move from the old one to the nodes.
type Networks struct {
	Old, Nodes Member
	// NewAtNodes is newDevicesAtNodes but in tests.
	NewAtNodes bool
	log        *slog.Logger
}

// Both are the two networks as the platform uses them.
func Both(old, nodes Member, log *slog.Logger) *Networks {
	return &Networks{Old: old, Nodes: nodes, NewAtNodes: newDevicesAtNodes, log: log}
}

// otherTimeout is what a join waits for the network that it does not go to.
const otherTimeout = 5 * time.Second

// Place says which network d connects to, or why none takes it. It makes nothing, so it is asked before the token is
// bound: a refusal here leaves the link good for every device.
//
//   - New devices go to the nodes. Only a platform that never had nodes that know devices goes on with the old network:
//     qits-bootstrap installs none, and its first person needs a way in. Once they answered, nothing of theirs leads back.
//   - A device that this token connected to the other network before a release changed the switch stays there.
//   - A person has a name once in both together, or a phone could never move to the nodes.
//
// While the other network is silent a new device connects all the same: that network goes away one day, and must block
// nobody. Only one that this token connected before and that the nodes do not have waits: it may be there, or removed.
func (n *Networks) Place(ctx context.Context, d Device) (Network, error) {
	to, other := n.Nodes, n.Old
	if !n.NewAtNodes {
		to, other = other, to
	}
	asking, cancel := context.WithTimeout(ctx, otherTimeout)
	there, silent := other.Entries(asking, d.Owner)
	cancel()
	if errors.Is(silent, errNoDevices) {
		silent = nil
	}
	if silent != nil {
		n.log.Warn("a device connects without a look at the other network, which does not answer: its name may be there already", "owner", d.Owner, "name", d.Name, "error", silent)
	}
	isIt := func(e Entry) bool { return e.PublicKey == d.PublicKey }
	if d.Asked && slices.ContainsFunc(there, isIt) {
		return other, nil
	}
	if err := to.Open(ctx); errors.Is(err, errNoDevices) {
		n.log.Warn("a new device goes to qits-network-access, as this platform never had nodes that know devices", "owner", d.Owner, "name", d.Name, "error", err)
		return n.Old, nil
	} else if err != nil {
		return nil, err
	}
	here, err := to.Entries(ctx, d.Owner)
	if err != nil {
		return nil, err
	}
	if d.Joined { // whatever name it says now, it has its own
		if slices.ContainsFunc(here, isIt) {
			return to, nil
		} else if silent != nil {
			return nil, silent
		}
		return nil, ErrRevoked
	}
	for _, e := range append(here, there...) {
		if e.Name != d.Name || isIt(e) {
			continue
		}
		if e.NeverSeen {
			return nil, ErrNameUnused
		}
		return nil, ErrNameTaken
	}
	return to, nil
}

// Disconnect asks both, also when one of them fails: a device can be in both.
func (n *Networks) Disconnect(ctx context.Context, owner uuid.UUID, publicKey string, since time.Time) error {
	return errors.Join(n.Old.Disconnect(ctx, owner, publicKey, since), n.Nodes.Disconnect(ctx, owner, publicKey, since))
}
