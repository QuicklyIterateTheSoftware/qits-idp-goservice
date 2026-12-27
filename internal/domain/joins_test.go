package domain_test

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The release before qits-5479 runs beside this one during a deployment, and again after a rollback. These
// are its statements: it must register nobody with a DEVICE token, and nobody under another id than the
// one a device was connected for.
func TestTheReleaseBeforeCannotMisuseATokenThatConnects(t *testing.T) {
	env := domEnv(t)
	reg := domRegister(t, env, "alice")
	device, err := env.RegisterTokens.MintDevice(t.Context(), "dev-client", time.Hour, reg.Account.UserID)
	if err != nil {
		t.Fatal(err)
	}
	invitation, err := env.RegisterTokens.MintConnecting(t.Context(), "dev-client", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	const consume = "UPDATE idp_register_token SET consumed_at = $2, created_user_id = $3 WHERE id = $1"
	for id, check := range map[uuid.UUID]string{device.ID: "device_registers_nobody", invitation.ID: "registers_the_reserved"} {
		if _, err := env.Pool.Exec(t.Context(), consume, id, time.Now(), reg.Account.UserID); err == nil || !strings.Contains(err.Error(), check) {
			t.Errorf("want the check %s, got %v", check, err)
		}
	}
	// What it mints itself connects nothing, and stays as good as before.
	id := uuid.New()
	domExec(t, env.Pool, "INSERT INTO idp_register_token (id, token_hash, minted_by, created_at, expires_at) VALUES ($1, 'h', 'old', now(), now() + interval '1 hour')", id)
	if open, err := env.RegisterTokens.DoorOpen(t.Context()); err != nil || !open {
		t.Errorf("open %v %v", open, err) // for the two above
	}
	domExec(t, env.Pool, "DELETE FROM idp_register_token WHERE key_id IS NOT NULL")
	if open, err := env.RegisterTokens.DoorOpen(t.Context()); err != nil || open {
		t.Errorf("a token without a download key opens the door: %v", err)
	}
	domExec(t, env.Pool, consume, id, time.Now(), reg.Account.UserID)
}
