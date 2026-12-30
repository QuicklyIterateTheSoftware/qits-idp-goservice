package domain_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"testing"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-idp-goservice/internal/config"
	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

func TestMain(m *testing.M) { testkit.Main(m) }

const verifier = "peer-verifier-0123456789-abcdefghijklmnopqrstuvwxyz"

func challenge() string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// signIn runs pc's authorize-and-exchange for a new person and returns the refresh token.
func signIn(t *testing.T, env *testkit.Env, pc config.PublicClient, name, redirect string, peer *uuid.UUID) string {
	t.Helper()
	ctx := context.Background()
	mint, _ := env.RegisterTokens.Mint(ctx, "bootstrap", domain.RegisterTokenTTL)
	reg, _, err := env.Registrations.WithToken(ctx, mint.Token, name, nil, false)
	if err != nil {
		t.Fatalf("register %s: %v", name, err)
	}
	code, err := env.Workstations.Authorize(ctx, pc, reg.Account.UserID, redirect, challenge(), peer)
	if err != nil {
		t.Fatalf("authorize %s: %v", name, err)
	}
	g, _, err := env.Workstations.ExchangeCode(ctx, pc, code, redirect, verifier)
	if err != nil {
		t.Fatalf("exchange %s: %v", name, err)
	}
	return g.RefreshToken
}

func deviceRemoved(device, owner, reason string) eventstream.Frame {
	return eventstream.Frame{
		ID:   uuid.NewString(),
		Name: domain.DeviceRemovedName,
		Payload: fmt.Sprintf(`{"eventId":%q,"deviceId":%q,"owner":%q,"name":"pixel","reason":%q,"occurredAt":"2026-12-18T00:00:00Z"}`,
			uuid.NewString(), device, owner, reason),
	}
}

func TestDeviceRemovedRevokesTheBoundFamilyOnly(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	ctx := context.Background()
	android := env.Cfg.AndroidClient

	revokedPeer, otherPeer := uuid.New(), uuid.New()
	bound := signIn(t, env, android, "phone-a", config.AndroidRedirectURI, &revokedPeer)
	other := signIn(t, env, android, "phone-b", config.AndroidRedirectURI, &otherPeer)
	cli := signIn(t, env, env.Cfg.CLIClient, "laptop", "http://127.0.0.1:9999/cb", nil)
	phoneA, _, err := env.Users.ByUsername(ctx, "phone-a")
	if err != nil {
		t.Fatal(err)
	}

	listener := domain.DeviceRemovedListener(env.Workstations.RevokeByDevice, nil)
	if listener.ConsumerID != domain.DeviceRemovedListenerID || len(listener.Names) != 1 || listener.Names[0] != "DeviceRemoved" {
		t.Fatalf("listener = %+v", listener)
	}
	if err := listener.Handle(ctx, nil, deviceRemoved(revokedPeer.String(), phoneA.UserID.String(), "REVOKED")); err != nil {
		t.Fatalf("handle DeviceRemoved: %v", err)
	}

	_, _, err = env.Workstations.Refresh(ctx, android, bound)
	var oerr *idpcrypto.OAuthError
	if !errors.As(err, &oerr) || oerr.Code != "invalid_grant" {
		t.Fatalf("refresh of the removed device's family: %v, want invalid_grant", err)
	}
	if _, _, err := env.Workstations.Refresh(ctx, android, other); err != nil {
		t.Fatalf("another device's family was touched: %v", err)
	}
	if _, _, err := env.Workstations.Refresh(ctx, env.Cfg.CLIClient, cli); err != nil {
		t.Fatalf("the CLI family was touched: %v", err)
	}

	// A redelivery, an unknown device and an unreadable payload are no failures.
	for _, f := range []eventstream.Frame{
		deviceRemoved(revokedPeer.String(), phoneA.UserID.String(), "REVOKED"),
		deviceRemoved(uuid.NewString(), phoneA.UserID.String(), "USER_DELETED"),
		deviceRemoved("", phoneA.UserID.String(), "REVOKED"),
		{ID: uuid.NewString(), Name: domain.DeviceRemovedName, Payload: "not json"},
	} {
		if err := listener.Handle(ctx, nil, f); err != nil {
			t.Fatalf("handle %s: %v", f.Payload, err)
		}
	}
}

// The services that take devices refuse one that is not the phone of the token (qits-5348).
func TestTheTokenOfThePhoneNamesIt(t *testing.T) {
	env := domTokEnv(t)
	phone := uuid.New()
	android, cli := env.Cfg.AndroidClient, env.Cfg.CLIClient
	claim := func(raw string) any { t.Helper(); return domClaims(t, env, raw)["peer_id"] }

	first := signIn(t, env, android, "alice", config.AndroidRedirectURI, &phone)
	next, _, err := env.Workstations.Refresh(t.Context(), android, first)
	if err != nil || claim(next.Access.AccessToken) != phone.String() {
		t.Errorf("after a refresh: %v %v", claim(next.Access.AccessToken), err)
	}
	alice, _, err := env.Users.ByUsername(t.Context(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	code, err := env.Workstations.Authorize(t.Context(), android, alice.UserID, config.AndroidRedirectURI, challenge(), &phone)
	if err != nil {
		t.Fatal(err)
	}
	signedIn, _, err := env.Workstations.ExchangeCode(t.Context(), android, code, config.AndroidRedirectURI, verifier)
	if err != nil || claim(signedIn.Access.AccessToken) != phone.String() {
		t.Errorf("after the sign-in: %v %v", claim(signedIn.Access.AccessToken), err)
	}
	// A service that acts for the phone acts for that phone.
	exchanged, _, err := env.Tokens.Exchanged(t.Context(), domain.Client{ClientID: "dev-qits-egress"}, signedIn.Access.AccessToken, env.CommissionedTokens)
	if err != nil || claim(exchanged.AccessToken) != phone.String() {
		t.Errorf("after an exchange: %v", err)
	}

	laptop, _, err := env.Workstations.Refresh(t.Context(), cli, signIn(t, env, cli, "bob", "http://127.0.0.1:9999/cb", nil))
	if err != nil || claim(laptop.Access.AccessToken) != nil {
		t.Errorf("a computer is no phone: %v %v", claim(laptop.Access.AccessToken), err)
	}
}
