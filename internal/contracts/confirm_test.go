package contracts_test

import (
	"testing"

	"qits.wohlben.eu/qits-idp-goservice/docs"
	"qits.wohlben.eu/qits-integrations-golib/contracts"
)

// The CLI asks before it revokes an invitation: one person's typo ends another person's way in.
func TestRevokingAnInvitationAsksFirst(t *testing.T) {
	actions, err := contracts.ReadActions(docs.OpenAPI)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range actions {
		if a.Command == "users invitations revoke" {
			if a.Confirm == "" {
				t.Error("no confirm")
			}
			return
		}
	}
	t.Error("no such command")
}
