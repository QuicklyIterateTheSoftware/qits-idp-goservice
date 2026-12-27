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

func peerRevoked(peer, reason string) eventstream.Frame {
	return eventstream.Frame{
		ID:   uuid.NewString(),
		Name: domain.PeerRevokedName,
		Payload: fmt.Sprintf(`{"eventId":%q,"peerId":%q,"kind":"DEVICE","peerName":"pixel","publicKey":"pk","tunnelIp":"100.64.0.9","reason":%q,"occurredAt":"2026-12-18T00:00:00Z"}`,
			uuid.NewString(), peer, reason),
	}
}

func TestPeerRevokedRevokesTheBoundFamilyOnly(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	ctx := context.Background()
	android := env.Cfg.AndroidClient

	revokedPeer, otherPeer := uuid.New(), uuid.New()
	bound := signIn(t, env, android, "phone-a", config.AndroidRedirectURI, &revokedPeer)
	other := signIn(t, env, android, "phone-b", config.AndroidRedirectURI, &otherPeer)
	cli := signIn(t, env, env.Cfg.CLIClient, "laptop", "http://127.0.0.1:9999/cb", nil)

	listener := domain.PeerRevokedListener(env.Workstations.RevokeByPeer, nil)
	if listener.ConsumerID != domain.PeerRevokedListenerID || len(listener.Names) != 1 || listener.Names[0] != "PeerRevoked" {
		t.Fatalf("listener = %+v", listener)
	}
	if err := listener.Handle(ctx, nil, peerRevoked(revokedPeer.String(), "REVOKED")); err != nil {
		t.Fatalf("handle PeerRevoked: %v", err)
	}

	_, _, err := env.Workstations.Refresh(ctx, android, bound)
	var oerr *idpcrypto.OAuthError
	if !errors.As(err, &oerr) || oerr.Code != "invalid_grant" {
		t.Fatalf("refresh of the revoked peer's family: %v, want invalid_grant", err)
	}
	if _, _, err := env.Workstations.Refresh(ctx, android, other); err != nil {
		t.Fatalf("another peer's family was touched: %v", err)
	}
	if _, _, err := env.Workstations.Refresh(ctx, env.Cfg.CLIClient, cli); err != nil {
		t.Fatalf("the CLI family was touched: %v", err)
	}

	// A redelivery, an unknown peer and an unreadable payload are no failures.
	for _, f := range []eventstream.Frame{
		peerRevoked(revokedPeer.String(), "REVOKED"),
		peerRevoked(uuid.NewString(), "USER_DELETED"),
		peerRevoked("", "REVOKED"),
		{ID: uuid.NewString(), Name: domain.PeerRevokedName, Payload: "not json"},
	} {
		if err := listener.Handle(ctx, nil, f); err != nil {
			t.Fatalf("handle %s: %v", f.Payload, err)
		}
	}
}
