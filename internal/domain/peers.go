package domain

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"qits.wohlben.eu/qits-eventstream-golib"
)

// PeerRevokedName is qits-network-access' event for a peer that stopped being
// ACTIVE (revoked, its user or node deleted, or replaced by a re-join).
const PeerRevokedName = "PeerRevoked"

// PeerRevokedListenerID keys the durable listener's claims and watermark. It
// is storage: never rename it.
const PeerRevokedListenerID = "qits-idp-goservice.PeerRevoked"

// peerRevoked is the part of qits-network-access' PeerRevoked read here
// (eventId, peerId, kind, peerName, publicKey, tunnelIp, reason, occurredAt).
type peerRevoked struct {
	PeerID   string `json:"peerId"`
	Kind     string `json:"kind"`
	PeerName string `json:"peerName"`
	Reason   string `json:"reason"`
}

// PeerRevokedListener ends every qits-android session bound to a revoked
// network-access peer: each refresh family with that peer_id is revoked by the
// path of DELETE /idp/api/devices/{familyId}, so the app's next refresh
// answers invalid_grant. That path publishes no event, so neither does this.
// It starts at the head of the log: a family is only ever bound to a peer that
// was active when the phone signed in.
//
// revoke is WorkstationCredentials.RevokeByPeer; it is a function so main can
// build the bus before the domain services that publish through it.
func PeerRevokedListener(revoke func(ctx context.Context, peerID uuid.UUID) ([]RevokedFamily, error), log *slog.Logger) eventstream.Listener {
	if log == nil {
		log = slog.Default()
	}
	return eventstream.Listener{
		ConsumerID: PeerRevokedListenerID,
		Names:      []string{PeerRevokedName},
		Handle: func(ctx context.Context, _ pgx.Tx, f eventstream.Frame) error {
			var e peerRevoked
			if err := f.Decode(&e); err != nil {
				// A payload that never decodes is never handled; it is no
				// reason to stop the listener.
				log.Warn("a PeerRevoked that does not decode is skipped", "event", f.ID, "error", err)
				return nil
			}
			peerID, err := uuid.Parse(strings.TrimSpace(e.PeerID))
			if err != nil {
				log.Warn("a PeerRevoked without a peer id is skipped", "event", f.ID, "peerId", e.PeerID)
				return nil
			}
			revoked, err := revoke(ctx, peerID)
			if err != nil {
				return fmt.Errorf("revoke the sessions of peer %s from event %s: %w", peerID, f.ID, err)
			}
			for _, fam := range revoked {
				log.Info("network-access peer revoked; its app session is revoked",
					"peerId", peerID, "peerName", e.PeerName, "peerKind", e.Kind, "reason", e.Reason,
					"familyId", fam.FamilyID, "userId", fam.UserID, "event", f.ID)
			}
			return nil
		},
	}
}

// DeviceRemovedName is the event of the service of the nodes for a device that was removed there.
const DeviceRemovedName = "DeviceRemoved"

// DeviceRemovedListenerID is storage, as PeerRevokedListenerID.
const DeviceRemovedListenerID = "qits-idp-goservice.DeviceRemoved"

// DeviceRemovedListener ends the qits-android sessions of the owner that are bound to a device removed at the
// nodes, as PeerRevokedListener does for qits-network-access. Whoever removes a phone there wants it out, so
// nobody asks whether it is still in the old network.
//
// revoke is WorkstationCredentials.RevokeByDevice.
func DeviceRemovedListener(revoke func(ctx context.Context, id uuid.UUID, owner string) ([]RevokedFamily, error), log *slog.Logger) eventstream.Listener {
	if log == nil {
		log = slog.Default()
	}
	return eventstream.Listener{
		ConsumerID: DeviceRemovedListenerID,
		Names:      []string{DeviceRemovedName},
		Handle: func(ctx context.Context, _ pgx.Tx, f eventstream.Frame) error {
			var e struct {
				DeviceID string `json:"deviceId"`
				Owner    string `json:"owner"`
				Name     string `json:"name"`
				Reason   string `json:"reason"`
			}
			if err := f.Decode(&e); err != nil {
				log.Warn("a DeviceRemoved that does not decode is skipped", "event", f.ID, "error", err)
				return nil
			}
			id, err := uuid.Parse(e.DeviceID)
			if err != nil {
				log.Warn("a DeviceRemoved without a device id is skipped", "event", f.ID, "deviceId", e.DeviceID)
				return nil
			}
			revoked, err := revoke(ctx, id, e.Owner)
			if err != nil {
				return fmt.Errorf("revoke the sessions of device %s from event %s: %w", id, f.ID, err)
			}
			for _, fam := range revoked {
				log.Info("a device was removed at the nodes; its app session is revoked",
					"deviceId", id, "name", e.Name, "reason", e.Reason, "familyId", fam.FamilyID, "userId", fam.UserID, "event", f.ID)
			}
			return nil
		},
	}
}
