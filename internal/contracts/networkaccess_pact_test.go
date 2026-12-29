package contracts_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/connect"
	"qits.wohlben.eu/qits-integrations-golib/contracts"
	networkaccessgoldenmasters "qits.wohlben.eu/qits-network-access-golden-masters"
)

// networkAccessClient makes every request of connect.NetworkAccess.
const networkAccessClient = "internal/connect.NetworkAccess.send"

// enrollBody is the recorded request with the management, which the idp always states.
var enrollBody = []byte(`{"ownerUserId":"7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e4f","name":"phone","publicKey":"AAAABgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAc=","management":"MANUAL"}`)

type pactBearer string

func (b pactBearer) Token(context.Context) (string, error) { return string(b), nil }

// networkAccessPact is what connecting a device asks of qits-network-access (connect.NetworkAccess):
// the enrollment with its two refusals that the device is told, the way back, and the end of the entry of a
// phone that moved to the nodes (connect.Mover).
func networkAccessPact(t *testing.T) contracts.ConsumerPact {
	gm := contracts.MustReadGoldenMasters(t, networkaccessgoldenmasters.FS, "qits-network-access-service")
	redeem := contracts.OnOperation("connectDevice")
	sweep := contracts.OnSchedule("the clean-up of devices whose register token ended, every 30 s")
	client := func(base string) *connect.NetworkAccess {
		return connect.NewNetworkAccess(base+"/network-access", pactBearer("a-contract-test-bearer"))
	}
	enroll := func(ctx context.Context, base string) error {
		var d struct{ OwnerUserID, Name, PublicKey string }
		if err := json.Unmarshal(enrollBody, &d); err != nil {
			return err
		}
		owner, err := uuid.Parse(d.OwnerUserID)
		if err != nil {
			return err
		}
		c, err := client(base).Connect(ctx, connect.Device{Owner: owner, Name: d.Name, PublicKey: d.PublicKey})
		if err == nil && (c.ID == "" || strings.HasPrefix(c.Server.Endpoint, ":") || c.AddressRange == "" || c.Domain == "" || c.Mtu == 0) {
			err = fmt.Errorf("no connection read: %+v", c)
		}
		return err
	}
	tunnel := []string{"peerId", "tunnelIp", "edge.publicKey", "edge.publicAddress", "edge.listenPort", "edge.dnsAddress", "edge.tunnelCidr", "edge.mtu", "edge.domain"}
	refused := func(state string, want error) contracts.GoldenRow {
		return contracts.GoldenRow{
			Trigger: redeem, State: state, OperationID: "enrollPeer", Variant: "(" + want.Error() + ")", Client: networkAccessClient,
			Consumes: []string{"error"}, Exact: []string{"error"}, Body: enrollBody, BodyType: "application/json",
			Call: func(ctx context.Context, base string, _ contracts.Operation) error {
				if err := enroll(ctx, base); !errors.Is(err, want) {
					return fmt.Errorf("want %v, got %v", want, err)
				}
				return nil
			},
		}
	}
	const enrolled = "a device qits-idp enrolled behind an announced private edge"
	const atTheNodes = "a device peer behind an announced private edge"
	moved := contracts.OnSchedule("ending the old entries of phones that moved to the nodes, every 2 minutes")
	return gm.Pact(t, "qits-idp-goservice", nil,
		contracts.GoldenRow{
			Trigger: redeem, State: "a device to enroll for qits-idp behind an announced private edge", OperationID: "enrollPeer",
			Client: networkAccessClient, Consumes: tunnel, Body: enrollBody, BodyType: "application/json",
			Call: func(ctx context.Context, base string, _ contracts.Operation) error { return enroll(ctx, base) },
		},
		contracts.GoldenRow{
			Trigger: redeem, State: enrolled, OperationID: "enrollPeer", Variant: "(the same device again)",
			Client: networkAccessClient, Consumes: tunnel, Body: enrollBody, BodyType: "application/json",
			Call: func(ctx context.Context, base string, _ contracts.Operation) error { return enroll(ctx, base) },
		},
		refused("a device to enroll for qits-idp whose name its owner has already", connect.ErrNameTaken),
		refused("a revoked device qits-idp enrolled behind an announced private edge", connect.ErrRevoked),
		contracts.GoldenRow{
			Trigger: redeem, State: enrolled, OperationID: "getPeers", Client: networkAccessClient,
			Consumes: []string{"[].name", "[].publicKey"},
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				owner, err := uuid.Parse(op.Params["ownerUserId"])
				if err != nil {
					return err
				}
				entries, err := client(base).Entries(ctx, owner)
				if err == nil && (len(entries) != 1 || entries[0].Name == "" || entries[0].PublicKey != op.Params["publicKey"]) {
					err = fmt.Errorf("the entries read %+v", entries)
				}
				return err
			},
		},
		contracts.GoldenRow{
			Trigger: sweep, State: enrolled, OperationID: "getPeers", Client: networkAccessClient,
			Consumes: []string{"[].id", "[].publicKey", "[].createdAt"},
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				owner, err := uuid.Parse(op.Params["ownerUserId"])
				if err != nil {
					return err
				}
				peers, err := client(base).Peers(ctx, owner)
				if err == nil && (len(peers) != 1 || peers[0].ID == "" || peers[0].CreatedAt.IsZero() || peers[0].PublicKey != op.Params["publicKey"]) {
					err = fmt.Errorf("the devices read %+v", peers)
				}
				return err
			},
		},
		contracts.GoldenRow{
			Trigger: sweep, State: "a device peer behind an announced private edge", OperationID: "getPeer", Client: networkAccessClient,
			Consumes: []string{"id", "publicKey", "createdAt"},
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				joined, err := client(base).JoinedAt(ctx, op.Params["peerId"], "AAAAAwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAc=")
				if err == nil && joined.IsZero() {
					err = errors.New("no age read")
				}
				return err
			},
		},
		contracts.GoldenRow{
			Trigger: sweep, State: enrolled, OperationID: "revokePeer", Client: networkAccessClient,
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				return client(base).Revoke(ctx, op.Params["peerId"])
			},
		},
		contracts.GoldenRow{
			Trigger: moved, State: atTheNodes, OperationID: "getPeers", Client: networkAccessClient, Query: map[string]string{"kind": "DEVICE", "status": "ACTIVE"},
			Consumes: []string{"[].id", "[].name", "[].publicKey", "[].ownerUserId"},
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				peers, err := client(base).AllPeers(ctx)
				if err == nil && (len(peers) != 1 || peers[0].ID != op.Params["peerId"] || peers[0].Name == "" || peers[0].PublicKey == "" || peers[0].OwnerUserID == "") {
					err = fmt.Errorf("the devices read %+v", peers)
				}
				return err
			},
		},
		contracts.GoldenRow{
			Trigger: moved, State: atTheNodes, OperationID: "endMovedPeer", Client: networkAccessClient,
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				return client(base).Moved(ctx, op.Params["peerId"])
			},
		},
	)
}
