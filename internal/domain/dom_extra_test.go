package domain_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
)

func TestClientRegistryRoutesByPrefix(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	made, err := env.ServiceClients.Create(ctx, "dev-qits-ci", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if c, known, ok, _ := env.Clients.Authenticate(ctx, "dev-qits-ci", made.Secret); !known || !ok || c.Commissioned {
		t.Fatalf("service route = %+v %v %v", c, known, ok)
	}
	if _, known, ok, _ := env.Clients.Authenticate(ctx, "dyn-none", made.Secret); known || ok {
		t.Fatal("a dyn- id reached the service clients")
	}
}

func TestAnAccountWithoutRolesHasAnEmptyList(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	reg := domRegister(t, env, "alice")
	domExec(t, env.Pool, "DELETE FROM idp_user_role")
	acct, _, err := env.Users.ByID(ctx, reg.Account.UserID)
	if err != nil || acct.Roles == nil || len(acct.Roles) != 0 {
		t.Fatalf("ByID roles = %#v %v", acct.Roles, err)
	}
	list, err := env.Users.List(ctx)
	if err != nil || len(list) != 1 || list[0].Roles == nil || len(list[0].Roles) != 0 {
		t.Fatalf("List = %#v %v", list, err)
	}
}

func TestDeviceRemovedListenerSurfacesAFailedRevocation(t *testing.T) {
	failing := func(context.Context, uuid.UUID, string) ([]domain.RevokedFamily, error) {
		return nil, errors.New("store down")
	}
	l := domain.DeviceRemovedListener(failing, domLog())
	if err := l.Handle(context.Background(), nil, deviceRemoved(uuid.NewString(), uuid.NewString(), "REVOKED")); err == nil {
		t.Fatal("a failed revocation was swallowed; the event would be lost")
	}
}

func TestResumeOfASecretWhoseDeviceIsGone(t *testing.T) {
	env := domEnv(t)
	ctx := context.Background()
	reg := domRegister(t, env, "alice")
	rem, _ := env.Devices.Remember(ctx, reg.Account, "x")
	domExec(t, env.Pool, "ALTER TABLE idp_device_secret DROP CONSTRAINT idp_device_secret_device_id_fkey")
	domExec(t, env.Pool, "UPDATE idp_device_secret SET device_id = $1", uuid.New())
	if _, known, ok, err := env.Devices.Resume(ctx, rem.Secret); !known || ok || err != nil {
		t.Fatalf("resume = %v %v %v", known, ok, err)
	}
}

// A delete that removes no row (a concurrent writer got there first) is a 404.
func TestDeletesThatRemoveNothingAreNotFound(t *testing.T) {
	ctx := context.Background()

	t.Run("commissioned token", func(t *testing.T) {
		env := domTokEnv(t)
		rec, _ := env.CommissionedTokens.Commission(ctx, domOwner, "workspace", "w", nil, nil, nil, nil)
		domSkip(t, env.Pool, "idp_token", "DELETE")
		domWant(t, env.CommissionedTokens.Delete(ctx, domOwner, rec.TokenID), "not_found")
	})
	t.Run("passkey", func(t *testing.T) {
		env := domEnv(t)
		reg := domRegister(t, env, "alice")
		_ = env.Users.AddPasskey(ctx, reg.Account.UserID, *domPasskey("c1"))
		domSkip(t, env.Pool, "idp_webauthn_credential", "DELETE")
		domWant(t, env.Users.RemovePasskey(ctx, reg.Account.UserID, "c1"), "not_found")
	})
}
