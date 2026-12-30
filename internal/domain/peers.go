package domain

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"qits.wohlben.eu/qits-eventstream-golib"
)

// DeviceRemovedName is the event of the service of the nodes for a device that was removed there.
const DeviceRemovedName = "DeviceRemoved"

// DeviceRemovedListenerID keys the durable listener's claims and watermark. It
// is storage: never rename it.
const DeviceRemovedListenerID = "qits-idp-goservice.DeviceRemoved"

// DeviceRemovedListener ends the qits-android sessions of the owner that are bound to a device removed at the
// nodes.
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
