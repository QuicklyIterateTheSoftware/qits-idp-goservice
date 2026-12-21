package certificate

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-integrations-golib/tlscert"
)

type recorder struct {
	name    string
	payload string
	err     error
}

func (r *recorder) HandleEvent(name string, payload []byte) error {
	r.name, r.payload = name, string(payload)
	return r.err
}

func TestListenerHandsEachCertificateEventToTheHolder(t *testing.T) {
	var _ Handler = (*tlscert.Holder)(nil)
	h := &recorder{}
	l := Listener(h)
	if l.ConsumerID != "qits-idp-goservice.certificates" {
		t.Errorf("consumer id = %q: it is storage and must not change", l.ConsumerID)
	}
	if want := []string{tlscert.EventIssued, tlscert.EventExpiring}; !reflect.DeepEqual(l.Names, want) {
		t.Errorf("names = %v, want %v", l.Names, want)
	}
	if err := l.Handle(context.Background(), nil, eventstream.Frame{Name: tlscert.EventIssued, Payload: `{"serial":"2"}`}); err != nil {
		t.Fatal(err)
	}
	if h.name != tlscert.EventIssued || h.payload != `{"serial":"2"}` {
		t.Errorf("holder got %q %q", h.name, h.payload)
	}
	h.err = errors.New("fetch failed")
	if err := l.Handle(context.Background(), nil, eventstream.Frame{Name: tlscert.EventExpiring}); !errors.Is(err, h.err) {
		t.Errorf("a holder error must reach the bus for redelivery, got %v", err)
	}
}
