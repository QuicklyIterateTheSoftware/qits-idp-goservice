package contracts_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/pact-foundation/pact-go/v2/matchers"

	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-idp-goservice/internal/connect"
	"qits.wohlben.eu/qits-idp-goservice/internal/contracts/foreign/nodescontrol"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-integrations-golib/contracts"
)

// seenNodes is a memory in which the nodes have answered for devices.
type seenNodes struct{}

func (seenNodes) HaveDevices(context.Context) (bool, error) { return true, nil }
func (seenNodes) SetHaveDevices(context.Context) error      { return nil }

const nodesClient = "internal/connect.Nodes.send"

func nodesGoldenMasters(t *testing.T) *contracts.GoldenMasters {
	return contracts.MustReadGoldenMasters(t, nodescontrol.FS, "nodes-control-goservice")
}

// nodesPact is what the idp asks of the service of the nodes (connect.Nodes).
func nodesPact(t *testing.T) contracts.ConsumerPact {
	// The bearer is that of the state: the nodes' recordings turn it into a service's token.
	as := map[string]string{"Authorization": "{authorization}"}
	client := func(base string, op contracts.Operation) *connect.Nodes {
		return connect.NewNodes(base+"/nodes", pactBearer(strings.TrimPrefix(op.Params["authorization"], "Bearer ")), seenNodes{}, nil, slog.New(slog.DiscardHandler))
	}
	const entrance = "an entrance for devices, asked by the person"
	const registered, open = "a device of a person, asked by a service", "an entrance for devices, asked by a service"
	sweep := contracts.OnSchedule("the clean-up of devices whose register token ended, every 30 s")
	followed := contracts.OnSchedule("following devices that ended in qits-network-access to the nodes, every 30 s and at each end")
	moved := contracts.OnSchedule("ending the old entries of phones that moved to the nodes, every 2 minutes")
	redeem := contracts.OnOperation("connectDevice")
	add := func(ctx context.Context, base string, op contracts.Operation) error {
		// The connection is a call of its own, which has a row of its own: here it is not answered.
		_, err := client(base, op).Add(ctx, connect.Device{Owner: uuid.MustParse(op.Params["owner"]), Name: "phone", PublicKey: phoneKey, Managed: true})
		return err
	}
	// The owner is the person of the state, whose device it already is: with another one the key is in use.
	body, err := json.Marshal(map[string]any{
		"managed": true, "name": "phone", "owner": matchers.FromProviderState("${owner}", "00000000-0000-4000-8000-000000000002"), "publicKey": phoneKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	return nodesGoldenMasters(t).Pact(t, "qits-idp-goservice", nil,
		contracts.GoldenRow{
			Trigger: redeem, State: entrance, OperationID: "getDeviceEntrance", Client: nodesClient, RequestHeaders: as, Consumes: []string{"node.id"},
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				return client(base, op).Open(ctx)
			},
		},
		contracts.GoldenRow{
			Trigger: redeem, State: registered, OperationID: "listDevices", Client: nodesClient, RequestHeaders: as, Consumes: []string{"devices[].name", "devices[].publicKey", "devices[].lastSeenAt"},
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				entries, err := client(base, op).Entries(ctx, uuid.MustParse(op.Params["owner"]))
				if err == nil && (len(entries) != 1 || entries[0].Name == "" || entries[0].PublicKey == "" || !entries[0].NeverSeen) {
					err = fmt.Errorf("the entries read %+v", entries)
				}
				return err
			},
		},
		contracts.GoldenRow{
			Trigger: redeem, State: open, OperationID: "createDevice", Client: nodesClient, RequestHeaders: as, Consumes: []string{"id"}, Body: body, BodyType: "application/json", Call: add,
		},
		contracts.GoldenRow{
			Trigger: redeem, State: open, OperationID: "getDeviceConnection", Client: nodesClient, RequestHeaders: as,
			Consumes: []string{"device", "address", "addressRange", "dns", "domain", "mtu", "publicKey", "endpoint", "allowedIps"},
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				c, err := client(base, op).Connection(ctx, op.Params["device"])
				if err == nil && (c.ID != op.Params["device"] || c.AddressRange == "" || c.Domain == "" || c.Mtu == 0) {
					err = fmt.Errorf("no connection read: %+v", c)
				}
				return err
			},
		},
		contracts.GoldenRow{
			Trigger: followed, State: registered, OperationID: "getDevice", Client: nodesClient, RequestHeaders: as, Consumes: []string{"id", "owner", "publicKey", "removedAt"},
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				d, err := client(base, op).Active(ctx, uuid.MustParse(op.Params["device"]))
				if err == nil && (d == nil || d.Owner != op.Params["owner"] || d.PublicKey == "") {
					err = fmt.Errorf("the active device is %+v", d)
				}
				return err
			},
		},
		contracts.GoldenRow{
			Trigger: moved, State: registered, OperationID: "getDevice", Client: nodesClient, RequestHeaders: as, Consumes: []string{"id", "owner", "publicKey", "createdAt", "lastSeenAt", "removedAt"},
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				d, err := client(base, op).Active(ctx, uuid.MustParse(op.Params["device"]))
				if err == nil && (d == nil || d.Owner != op.Params["owner"] || d.PublicKey == "" || d.CreatedAt.IsZero()) {
					err = fmt.Errorf("the active device is %+v", d)
				}
				return err
			},
		},
		contracts.GoldenRow{
			Trigger: moved, State: entrance, OperationID: "getDeviceEntrance", Client: nodesClient, RequestHeaders: as, Consumes: []string{"node.id", "problem"},
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				return client(base, op).Open(ctx)
			},
		},
		contracts.GoldenRow{
			Trigger: sweep, State: registered, OperationID: "listDevices", Client: nodesClient, RequestHeaders: as, Consumes: []string{"devices[].id", "devices[].publicKey", "devices[].createdAt"},
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				devices, err := client(base, op).Devices(ctx, uuid.MustParse(op.Params["owner"]))
				if err == nil && (len(devices) != 1 || devices[0].ID == "" || devices[0].PublicKey == "" || devices[0].CreatedAt.IsZero()) {
					err = fmt.Errorf("the devices read %+v", devices)
				}
				return err
			},
		},
		contracts.GoldenRow{
			Trigger: sweep, State: registered, OperationID: "removeDevice", Client: nodesClient, RequestHeaders: as, Consumes: []string{"id"},
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				return client(base, op).Remove(ctx, op.Params["device"])
			},
		},
	)
}

// phoneKey is that of the recorded device.
const phoneKey = "cGhvbmUgICAgICAgICAgICAgICAgICAgICAgICAgICA="

// deviceRemovedPact is what the DeviceRemoved listener reads, through the real listener: the sessions of the
// payload's owner on the payload's device end.
func deviceRemovedPact(t *testing.T) contracts.ConsumerPact {
	return nodesGoldenMasters(t).EventPact(t, "qits-idp-goservice", contracts.GoldenEvent{
		Event: domain.DeviceRemovedName, State: "a device of a person, asked by a service", OperationID: "removeDevice",
		Listener: domain.DeviceRemovedListenerID, Consumes: []string{"deviceId", "owner", "name", "reason"},
		Handle: func(ctx context.Context, payload []byte) error {
			var sent struct{ DeviceID, Owner string }
			if err := json.Unmarshal(payload, &sent); err != nil {
				return err
			}
			var ended []string
			l := domain.DeviceRemovedListener(func(_ context.Context, id uuid.UUID, owner string) ([]domain.RevokedFamily, error) {
				ended = append(ended, id.String()+" "+owner)
				return nil, nil
			}, slog.New(slog.DiscardHandler))
			if err := l.Handle(ctx, nil, eventstream.Frame{ID: "contract-event", Name: domain.DeviceRemovedName, Payload: string(payload)}); err != nil {
				return err
			}
			if len(ended) != 1 || ended[0] != sent.DeviceID+" "+sent.Owner {
				return fmt.Errorf("the event of device %s of %s ended %v", sent.DeviceID, sent.Owner, ended)
			}
			return nil
		},
	})
}
