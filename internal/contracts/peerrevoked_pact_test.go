package contracts_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"testing"

	"github.com/google/uuid"
	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-integrations-golib/contracts"
	networkaccessgoldenmasters "qits.wohlben.eu/qits-network-access-golden-masters"

	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
)

// peerRevokedPact is what the PeerRevoked listener reads of qits-network-access'
// PeerRevoked (peerId, kind, peerName, reason), from the payload its revokePeer
// recorded, through the real listener: it must revoke the sessions of the
// payload's peer. The provider is named as its consumers pact against it,
// qits-network-access-service.
func peerRevokedPact(t *testing.T) contracts.ConsumerPact {
	gm := contracts.MustReadGoldenMasters(t, networkaccessgoldenmasters.FS, "qits-network-access-service")
	return gm.EventPact(t, "qits-idp-goservice", contracts.GoldenEvent{
		Event: domain.PeerRevokedName, State: "a device peer behind an announced private edge", OperationID: "revokePeer",
		Listener: domain.PeerRevokedListenerID,
		Consumes: []string{"peerId", "kind", "peerName", "reason"},
		Handle: func(ctx context.Context, payload []byte) error {
			var sent struct{ PeerID string }
			if err := json.Unmarshal(payload, &sent); err != nil {
				return err
			}
			var revoked []uuid.UUID
			l := domain.PeerRevokedListener(func(_ context.Context, peerID uuid.UUID) ([]domain.RevokedFamily, error) {
				revoked = append(revoked, peerID)
				return nil, nil
			}, slog.New(slog.DiscardHandler))
			if err := l.Handle(ctx, nil, eventstream.Frame{ID: "contract-event", Name: domain.PeerRevokedName, Payload: string(payload)}); err != nil {
				return err
			}
			if len(revoked) != 1 || revoked[0].String() != sent.PeerID {
				return fmt.Errorf("the event of peer %s revoked the sessions of %v", sent.PeerID, revoked)
			}
			return nil
		},
	})
}
