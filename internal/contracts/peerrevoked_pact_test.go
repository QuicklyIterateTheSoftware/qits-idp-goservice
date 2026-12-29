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
// PeerRevoked (peerId, kind, peerName, publicKey, reason), from the payload its revokePeer
// recorded, through the real listener: it must revoke the sessions of the
// payload's peer. The provider is named as its consumers pact against it,
// qits-network-access-service.
func peerRevokedPact(t *testing.T) contracts.ConsumerPact {
	gm := contracts.MustReadGoldenMasters(t, networkaccessgoldenmasters.FS, "qits-network-access-service")
	return gm.EventPact(t, "qits-idp-goservice", peerRevoked("revokePeer", false), peerRevoked("endMovedPeer", true))
}

// peerRevoked is the event of one operation. Only that of endMovedPeer is a move, which keeps the phone signed in.
func peerRevoked(operation string, moved bool) contracts.GoldenEvent {
	return contracts.GoldenEvent{
		Event: domain.PeerRevokedName, State: "a device peer behind an announced private edge", OperationID: operation,
		Listener: domain.PeerRevokedListenerID,
		Consumes: []string{"peerId", "kind", "peerName", "publicKey", "reason"},
		Handle: func(ctx context.Context, payload []byte) error {
			var sent struct{ PeerID, PublicKey string }
			if err := json.Unmarshal(payload, &sent); err != nil {
				return err
			}
			var ended []domain.EndedPeer
			l := domain.PeerRevokedListener(func(_ context.Context, peer domain.EndedPeer) ([]domain.RevokedFamily, error) {
				ended = append(ended, peer)
				return nil, nil
			}, slog.New(slog.DiscardHandler))
			if err := l.Handle(ctx, nil, eventstream.Frame{ID: "contract-event", Name: domain.PeerRevokedName, Payload: string(payload)}); err != nil {
				return err
			}
			if want := (domain.EndedPeer{ID: uuid.MustParse(sent.PeerID), PublicKey: sent.PublicKey, Moved: moved}); len(ended) != 1 || ended[0] != want {
				return fmt.Errorf("the event of the ended peer %+v is %+v", want, ended)
			}
			return nil
		},
	}
}
