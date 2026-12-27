package domain_test

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// What nobody can use any more does not keep the public path open: a token counts as long as its maker
// may make it.
func TestATokenWhoseMakerLostTheRoleOpensNoDoor(t *testing.T) {
	env := domEnv(t)
	alice, bob := domRegister(t, env, "alice").Account.UserID, domRegister(t, env, "bob").Account.UserID
	door := func(want bool, when string) {
		t.Helper()
		if open, err := env.RegisterTokens.DoorOpen(t.Context()); err != nil || open != want {
			t.Errorf("%s: open %v, %v", when, open, err)
		}
	}
	invitation, err := env.RegisterTokens.MintConnecting(t.Context(), "user:"+alice.String(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.RegisterTokens.MintDevice(t.Context(), "user:"+alice.String(), time.Hour, bob); err != nil {
		t.Fatal(err)
	}
	door(true, "an admin's tokens")
	domExec(t, env.Pool, "DELETE FROM idp_user_role WHERE user_id = $1", alice)
	door(false, "the maker is no admin")
	domExec(t, env.Pool, "UPDATE idp_register_token SET expires_at = now() - interval '1 minute' WHERE id = $1", invitation.ID)
	door(false, "and the invitation has expired")
	if _, err := env.RegisterTokens.MintDevice(t.Context(), "user:"+alice.String(), time.Hour, alice); err != nil {
		t.Fatal(err)
	}
	door(true, "a device token for oneself needs no role")
	// Whatever ended by a revoke stays for its 15 minutes, so that the ingress hears of the key.
	domExec(t, env.Pool, "DELETE FROM idp_register_token WHERE key_id IS NOT NULL AND id <> $1", invitation.ID)
	domExec(t, env.Pool, "UPDATE idp_register_token SET revoked_at = now(), expires_at = now() + interval '1 hour' WHERE id = $1", invitation.ID)
	door(true, "just revoked")
}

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
