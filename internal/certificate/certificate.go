// Package certificate keeps the idp's public certificate current: the durable
// listener that asks the qits-integrations-golib tlscert holder to fetch when
// qits-certificates says a certificate it wants exists (qits-4300), as every
// other Go service on the platform does.
package certificate

import (
	"context"

	"github.com/jackc/pgx/v5"

	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-integrations-golib/tlscert"
)

// ListenerID is the durable listener's consumer id. It is storage: never
// change it.
const ListenerID = "qits-idp-goservice.certificates"

// Events are the qits-certificates events that may bring a new certificate.
var Events = []string{tlscert.EventIssued, tlscert.EventExpiring}

// Handler is what the listener needs of the holder: *tlscert.Holder.
type Handler interface {
	HandleEvent(name string, payload []byte) error
}

// Listener asks h to fetch when an event says a certificate it wants exists.
// A missed event is repaired by the holder's own deadline.
func Listener(h Handler) eventstream.Listener {
	return eventstream.Listener{
		ConsumerID: ListenerID,
		Names:      Events,
		Handle: func(_ context.Context, _ pgx.Tx, f eventstream.Frame) error {
			return h.HandleEvent(f.Name, []byte(f.Payload))
		},
	}
}
