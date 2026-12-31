package contracts_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"qits.wohlben.eu/qits-idp-goservice/internal/config"
	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/store"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/publicgrant"
)

const (
	stateCaller          = "test-broad"
	stateCallerSecret    = "test-broad-secret"
	stateExchangeActor   = "dev-qits-egress"
	stateExchangeSecret  = "dev-qits-egress-secret"
	stateContextKind     = "contract"
	stateContextID       = "run-1"
	stateCodeVerifier    = "contract-verifier-0123456789-abcdefghijklmnopqrstuvwxyz"
	stateRedirectURI     = "http://127.0.0.1:53682/callback"
	stateCLIPageURI      = "http://dev-qits-idp:8080/idp/connect/cli"
	statePeerID          = "00000000-0000-4000-8000-0000000000aa"
	stateRefusedGitRef   = "refs/tags/contract"
	stateGitRef          = "refs/heads/ticket/contract"
	stateReleaseAutoRef  = "refs/heads/rel/qits-idp-service-rr-268/auto/openapi"
	stateReleaseCtxID    = "rel-qits-idp-service-rr-268-step-9-1"
	stateWorkspaceID     = "7"
	stateRefinementID    = "41"
	statePassword        = "contract-password"
	stateReturnHost      = "ci.qits.localhost:8080"
	stateReturnPath      = "/ci/runs"
	stateAudience        = "qits-platform"
	stateProjectAgentCtx = "qits-developer"
	stateProjectAgentSub = "tok-project-agent-qits-developer"
	stateHandbackID      = "dyn-contract-run-1-0000000000000000000001"
	stateHandbackSecret  = "0000000000000000000000000000000000000000002"
	contractKeyKid       = "contract-signing-key"
	contractKeyPrivB64   = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDDbY785uCWc0brQ+95o2gNi6tX" +
		"ZSHC+Aycv3W0TjAG5YVjXJoS6Mh6OOrZDL7O867BibZAq8dT4qFDiddYYnwj6VdFoI+WagVhcVd6" +
		"UEyntptKR6s2oF/8Glz9mP9xbuvh7r2AOQr7dwKE5OmxSFfPK41qcqH6HzjRiqEA+V32XPYCSvhP" +
		"mFMyWCOM5qBZpf8GQgw+a52IxDxS/mmlHakRNwBSLYPfkvY7BUwHOqNDLKQFwghmAcz2o1RJCYnL" +
		"42N1Izgwl+OC7FHbdifgOmnkeScZuFM5D5n3T+d5TxRU4qGHMOX+1RulP1D2KGomZGZewjJLHaFc" +
		"QKYKEsig6oyXAgMBAAECggEAMf2qGJaEt+e4KgGAVljPCrwCMgJ8PvAN5eDyHpPrpC/9TZwIC7NB" +
		"aUZ7CNfCTZU3TGnKVcO7YwFzqB+wFvtmbxdHDFgUsvDe/HyuWGsHGNXU5ozrxrcCpq4lwHdtTJqH" +
		"u41DK3QsE4RvgAhAoWl0kNm+vI6jUaS/95YjNmkTuKu/i3Xz0tzfqb3yguwzTSLa3/kYqO6t+zal" +
		"9jboO39K85/OhNS1IKxaz0cIYC26tTC1awEe110J6mvOkbOBz7tJlktUsyhyhIyR7kteUM2ptQc+" +
		"KArQoTzXzEwjiGZ/C15HM4L8KCNkqS6aQtxk1xqR11Fj200yH/azfb65MziDTQKBgQDbMqpXyFu1" +
		"soBFuuMFdrRBdvdEw2v+ZppC6lJqlQ/Ez7Y4SzEw+Z+IW4U1inihv4B8kI9sEuOQ90RV8RortaIP" +
		"dQq37kc6SIP0fnQcOSuz1Q54w+cU18w1eDAac3hAmQ++wrlObmLu3bgABxrw1DDc0STVSZxx/PS4" +
		"1BKa/XhKswKBgQDkPTz35JDz+zfru9C8bDb/wHKl6m+69Sr4xvnaZHQDUSqfsEMEwvlyK21PguMk" +
		"81C8iA5Wl8KdlVppnh/ESa8rrX/jm7Kp3pvJt1uwQb8fM44HcOpA/3zO/2GG8FpzaQnIHcH8l1Eg" +
		"EsTu1HT5LgzT6fdhIjKa2asVpc6Yo4T4jQKBgQDHvta9oaX44E3FvTUtgGtokIlpjw91R3hha/ho" +
		"iadR+NobWGHeOEspTgUIskOVWdYzLOSVXm0jaEBMdKYdmKmynjyDOc6MjRI6FZWnNm3dtVQ3toV4" +
		"V+IOA5UKNZkqfJB9jCKjFzJua3tGAzOIrEROpQOEnUzEDvfPCepedIZOwwKBgFCEig2pxLlN1tyC" +
		"1ZCjXIO9ELUXj3MVKqO5DkvNRGAnMjJDrGDxp65vQ5DZS+itLb5VATnrL+0H022PKwXEONffzU4u" +
		"j0j+D1eKJ/52M0Z+mYxmeT2U5CLiVTWVdVNhquG+HcFOYIBAHtlieiGt7TiVQYAy4EdgospwRAH1" +
		"LePBAoGAH14blBOnHV6WFZyhaep92iM7BxRMfY4c10Bib299QvRaLVX57skwNMhPohYp7L+864AF" +
		"AOYaWLhdTLYLsfBoMfzzWeYk+vsDspPGGeHDJI16OPYQL3iKv/cBV3LArC38TyLmJOSyutCpTiZM" +
		"dDCSezbwKn5Pk0sb60q0wdJfM1I="
	contractKeyPubB64 = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAw22O/ObglnNG60PveaNoDYurV2UhwvgM" +
		"nL91tE4wBuWFY1yaEujIejjq2Qy+zvOuwYm2QKvHU+KhQ4nXWGJ8I+lXRaCPlmoFYXFXelBMp7ab" +
		"SkerNqBf/Bpc/Zj/cW7r4e69gDkK+3cChOTpsUhXzyuNanKh+h840YqhAPld9lz2Akr4T5hTMlgj" +
		"jOagWaX/BkIMPmudiMQ8Uv5ppR2pETcAUi2D35L2OwVMBzqjQyykBcIIZgHM9qNUSQmJy+NjdSM4" +
		"MJfjguxR23Yn4Dpp5HknGbhTOQ+Z90/neU8UVOKhhzDl/tUbpT9Q9ihqJmRmXsIySx2hXECmChLI" +
		"oOqMlwIDAQAB"
)

func adoptedClients() map[string]string {
	return map[string]string{
		"test-broad":        stateCallerSecret,
		"test-narrow":       "test-narrow-secret",
		"test-audienceless": "test-audienceless-secret",
		"test-role-thief":   "test-role-thief-secret",
	}
}

func basicAuthHeader(id, secret string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(id+":"+secret))
}

func callerAuth() string {
	return basicAuthHeader(stateCaller, stateCallerSecret)
}

func s256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func randHex4() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

type stateResult struct {
	params       map[string]string
	uniqueTokens []string
}

type states struct {
	t             *testing.T
	env           *testkit.Env
	publicDoorURL string
}

func newStates(t *testing.T, env *testkit.Env, publicDoorURL string) *states {
	return &states{t: t, env: env, publicDoorURL: publicDoorURL}
}

func (s *states) ctx() context.Context { return context.Background() }

func (s *states) caller() map[string]string {
	return map[string]string{
		"authorization":  callerAuth(),
		"callerClientId": stateCaller,
	}
}

func cloneWith(base map[string]string, kvs ...string) map[string]string {
	out := make(map[string]string, len(base)+len(kvs)/2)
	for k, v := range base {
		out[k] = v
	}
	for i := 0; i < len(kvs); i += 2 {
		out[kvs[i]] = kvs[i+1]
	}
	return out
}

func (s *states) person(withAdmin bool) domain.Account {
	ctx := s.ctx()
	id := uuid.New()
	username := "contract-" + id.String()
	now := time.Now().UTC().Truncate(time.Microsecond)
	q := store.New(s.env.Pool)
	if _, err := q.InsertUser(ctx, store.InsertUserParams{
		ID:        pgtype.UUID{Bytes: id, Valid: true},
		Username:  username,
		CreatedAt: pgtype.Timestamptz{Time: now, Valid: true},
	}); err != nil {
		s.t.Fatalf("seed user: %v", err)
	}
	var roles []string
	if withAdmin {
		if err := q.InsertUserRole(ctx, store.InsertUserRoleParams{
			UserID:    pgtype.UUID{Bytes: id, Valid: true},
			Role:      idpcrypto.RoleAdmin,
			CreatedAt: pgtype.Timestamptz{Time: now, Valid: true},
		}); err != nil {
			s.t.Fatalf("seed role: %v", err)
		}
		roles = []string{idpcrypto.RoleAdmin}
	}
	return domain.Account{UserID: id, Username: username, Roles: roles, CreatedAt: now}
}

func (s *states) installContractKey() {
	ctx := s.ctx()
	active := s.env.Keys.Active()
	if active != nil && active.Kid == contractKeyKid && len(s.env.Keys.Published()) == 1 {
		return
	}
	q := store.New(s.env.Pool)
	if err := q.DeleteAllSigningKeys(ctx); err != nil {
		s.t.Fatalf("delete signing keys: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	privPEM := "-----BEGIN PRIVATE KEY-----\n" + contractKeyPrivB64 + "\n-----END PRIVATE KEY-----\n"
	pubPEM := "-----BEGIN PUBLIC KEY-----\n" + contractKeyPubB64 + "\n-----END PUBLIC KEY-----\n"
	if err := q.InsertSigningKey(ctx, store.InsertSigningKeyParams{
		Kid:           contractKeyKid,
		Algorithm:     domain.SigningAlgorithm,
		Status:        "ACTIVE",
		PrivateKeyPem: privPEM,
		PublicKeyPem:  pubPEM,
		CreatedAt:     pgtype.Timestamptz{Time: now, Valid: true},
	}); err != nil {
		s.t.Fatalf("insert contract signing key: %v", err)
	}
	if err := s.env.Keys.Reload(ctx); err != nil {
		s.t.Fatalf("reload signing keys: %v", err)
	}
}

func (s *states) ensureExchangeActor() string {
	ctx := s.ctx()
	_, _ = s.env.Pool.Exec(ctx, "DELETE FROM idp_service_client WHERE client_id = $1", stateExchangeActor)
	now := time.Now().UTC().Truncate(time.Microsecond)
	if _, err := store.New(s.env.Pool).InsertServiceClient(ctx, store.InsertServiceClientParams{
		ClientID:   stateExchangeActor,
		SecretHash: idpcrypto.HashSecret(stateExchangeSecret),
		CreatedBy:  stateCaller,
		CreatedAt:  pgtype.Timestamptz{Time: now, Valid: true},
	}); err != nil {
		s.t.Fatalf("seed exchange actor: %v", err)
	}
	if err := s.env.ServiceClients.Reload(ctx); err != nil {
		s.t.Fatalf("reload service clients: %v", err)
	}
	return basicAuthHeader(stateExchangeActor, stateExchangeSecret)
}

func (s *states) seedCommissionedClient(clientID, secret string) {
	ctx := s.ctx()
	_ = s.env.DynamicClients.Decommission(ctx, stateCaller, clientID)
	_, _ = s.env.Pool.Exec(ctx, "DELETE FROM idp_client WHERE client_id = $1", clientID)
	s.env.DynamicClients.ClearCache()
	now := time.Now().UTC().Truncate(time.Microsecond)
	if _, err := store.New(s.env.Pool).InsertCommissionedClient(ctx, store.InsertCommissionedClientParams{
		ClientID:    clientID,
		SecretHash:  idpcrypto.HashSecret(secret),
		Owner:       stateCaller,
		ContextKind: stateContextKind,
		ContextID:   stateContextID,
		CreatedAt:   pgtype.Timestamptz{Time: now, Valid: true},
	}); err != nil {
		s.t.Fatalf("seed commissioned client: %v", err)
	}
}

func (s *states) personsToken() string {
	s.installContractKey()
	acct := s.person(true)
	tok, err := s.env.Tokens.ForPublicClient(s.env.Cfg.CLIClient, acct.UserID, acct.Roles)
	if err != nil {
		s.t.Fatalf("mint person cli token: %v", err)
	}
	return tok.AccessToken
}

func (s *states) adminBearer() stateResult {
	s.installContractKey()
	acct := s.person(true)
	tok, err := s.env.Tokens.ForPublicClient(s.env.Cfg.CLIClient, acct.UserID, acct.Roles)
	if err != nil {
		s.t.Fatalf("mint admin bearer: %v", err)
	}
	return stateResult{
		params: map[string]string{
			"authorization": "Bearer " + tok.AccessToken,
			"userId":        acct.UserID.String(),
		},
		uniqueTokens: []string{tok.AccessToken},
	}
}

func (s *states) commissioning(kvs ...string) stateResult {
	return stateResult{params: cloneWith(s.caller(), kvs...)}
}

func (s *states) all() map[string]func(stated map[string]any) stateResult {
	m := map[string]func(map[string]any) stateResult{
		"a service client with the system role": func(_ map[string]any) stateResult {
			return stateResult{params: cloneWith(s.caller(), "clientSecret", stateCallerSecret)}
		},
		"a service client whose stated Git refs are refused": func(_ map[string]any) stateResult {
			return stateResult{params: cloneWith(s.caller(), "clientSecret", stateCallerSecret, "refusedGitRef", stateRefusedGitRef)}
		},
		"a published signing key": func(_ map[string]any) stateResult {
			s.installContractKey()
			return stateResult{params: map[string]string{"kid": contractKeyKid}}
		},
		"a commissioned client": func(stated map[string]any) stateResult {
			if id, ok := statedStr(stated, "clientId"); ok && len(id) > 4 && id[:4] == "dyn-" {
				if sec, ok2 := statedStr(stated, "clientSecret"); ok2 {
					s.seedCommissionedClient(id, sec)
					return stateResult{params: cloneWith(s.caller(), "clientId", id, "clientSecret", sec, "secret", sec, "audience", stateAudience)}
				}
			}
			_, _ = s.env.Pool.Exec(s.ctx(), "DELETE FROM idp_client WHERE owner = $1", stateCaller)
			s.env.DynamicClients.ClearCache()
			rec, err := s.env.DynamicClients.Commission(s.ctx(), stateCaller, stateContextKind, stateContextID, nil, nil)
			if err != nil {
				s.t.Fatalf("commission client: %v", err)
			}
			return stateResult{
				params:       cloneWith(s.caller(), "clientId", rec.ClientID, "clientSecret", rec.Secret, "secret", rec.Secret, "audience", stateAudience),
				uniqueTokens: []string{rec.ClientID[len(rec.ClientID)-22:], rec.Secret},
			}
		},
		"no commissioned client with the given id": func(_ map[string]any) stateResult {
			return stateResult{params: cloneWith(s.caller(),
				"clientId", "dyn-contract-unknown",
				"clientSecret", "contract-unknown-secret",
				"secret", "contract-unknown-secret",
				"audience", stateAudience,
			)}
		},
		"a commissioned client handing itself back": func(stated map[string]any) stateResult {
			id := stateHandbackID
			sec := stateHandbackSecret
			if v, ok := statedStr(stated, "clientId"); ok && len(v) > 4 && v[:4] == "dyn-" {
				if sv, ok2 := statedStr(stated, "clientSecret"); ok2 {
					id, sec = v, sv
				}
			}
			s.seedCommissionedClient(id, sec)
			return stateResult{params: map[string]string{
				"authorization": basicAuthHeader(id, sec),
				"clientId":      id,
				"clientSecret":  sec,
				"secret":        sec,
			}}
		},
		"a commissioned token": func(_ map[string]any) stateResult {
			_, _ = s.env.Pool.Exec(s.ctx(), "DELETE FROM idp_token WHERE owner = $1", stateCaller)
			rec, err := s.env.CommissionedTokens.Commission(s.ctx(), stateCaller, stateContextKind, stateContextID, nil, nil, nil, nil)
			if err != nil {
				s.t.Fatalf("commission token: %v", err)
			}
			return stateResult{
				params:       cloneWith(s.caller(), "tokenId", rec.TokenID.String(), "token", rec.Token),
				uniqueTokens: []string{rec.Token[len(idpcrypto.TokenValuePrefix):], rec.Subject[len(rec.Subject)-22:]},
			}
		},
		"a commissioned token that was deleted": func(_ map[string]any) stateResult {
			rec, err := s.env.CommissionedTokens.Commission(s.ctx(), stateCaller, stateContextKind, stateContextID, nil, nil, nil, nil)
			if err != nil {
				s.t.Fatalf("commission token: %v", err)
			}
			if err := s.env.CommissionedTokens.Delete(s.ctx(), stateCaller, rec.TokenID); err != nil {
				s.t.Fatalf("delete commissioned token: %v", err)
			}
			return stateResult{
				params:       cloneWith(s.caller(), "tokenId", rec.TokenID.String(), "token", rec.Token),
				uniqueTokens: []string{rec.Token[len(idpcrypto.TokenValuePrefix):]},
			}
		},
		"no commissioned token with the given id": func(_ map[string]any) stateResult {
			return stateResult{params: cloneWith(s.caller(),
				"tokenId", uuid.New().String(),
				"token", idpcrypto.TokenValuePrefix+"contract-unknown",
			)}
		},
		"a signed-in person": func(_ map[string]any) stateResult {
			acct := s.person(true)
			opened, err := s.env.Sessions.Open(s.ctx(), acct, nil)
			if err != nil {
				s.t.Fatalf("open session: %v", err)
			}
			return stateResult{
				params:       cloneWith(s.caller(), "sessionToken", opened.Token, "userId", acct.UserID.String()),
				uniqueTokens: []string{opened.Token},
			}
		},
		"no session with the given token": func(_ map[string]any) stateResult {
			return stateResult{params: cloneWith(s.caller(), "sessionToken", "contract-unknown-session")}
		},
		"a remembered device": func(_ map[string]any) stateResult {
			s.installContractKey()
			acct := s.person(true)
			rem, err := s.env.Devices.Remember(s.ctx(), acct, "contract-browser/1.0")
			if err != nil {
				s.t.Fatalf("remember device: %v", err)
			}
			tok, err := s.env.Tokens.ForPublicClient(s.env.Cfg.CLIClient, acct.UserID, acct.Roles)
			if err != nil {
				s.t.Fatalf("mint cli token: %v", err)
			}
			return stateResult{
				params: map[string]string{
					"authorization": "Bearer " + tok.AccessToken,
					"sessionToken":  rem.Session.Token,
					"deviceSecret":  rem.Secret,
					"deviceId":      rem.DeviceID.String(),
					"userId":        acct.UserID.String(),
				},
				uniqueTokens: []string{rem.Session.Token, rem.Secret, tok.AccessToken},
			}
		},
		"a remembered device, read with a bearer": func(_ map[string]any) stateResult {
			s.installContractKey()
			acct := s.person(true)
			rem, err := s.env.Devices.Remember(s.ctx(), acct, "contract-browser/1.0")
			if err != nil {
				s.t.Fatalf("remember device: %v", err)
			}
			tok, err := s.env.Tokens.ForPublicClient(s.env.Cfg.CLIClient, acct.UserID, acct.Roles)
			if err != nil {
				s.t.Fatalf("mint cli token: %v", err)
			}
			return stateResult{
				params: map[string]string{
					"authorization": "Bearer " + tok.AccessToken,
					"deviceId":      rem.DeviceID.String(),
					"userId":        acct.UserID.String(),
				},
				uniqueTokens: []string{tok.AccessToken},
			}
		},
		"a registered passkey": func(_ map[string]any) stateResult {
			acct := s.person(true)
			older := uuid.New().String()
			newer := uuid.New().String()
			for _, cid := range []string{older, newer} {
				if err := s.env.Users.AddPasskey(s.ctx(), acct.UserID, domain.NewPasskey{
					CredentialID:       cid,
					AAGUID:             uuid.Nil,
					PublicKeySPKI:      []byte{1, 2, 3, 4},
					PublicKeyAlgorithm: -7,
					Counter:            0,
				}); err != nil {
					s.t.Fatalf("add passkey: %v", err)
				}
			}
			backdated := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
			_, _ = s.env.Pool.Exec(s.ctx(), "UPDATE idp_webauthn_credential SET created_at = $1 WHERE credential_id = $2", backdated, older)
			opened, err := s.env.Sessions.Open(s.ctx(), acct, nil)
			if err != nil {
				s.t.Fatalf("open session: %v", err)
			}
			return stateResult{
				params: map[string]string{
					"sessionToken":      opened.Token,
					"credentialId":      newer,
					"otherCredentialId": older,
					"userId":            acct.UserID.String(),
				},
				uniqueTokens: []string{opened.Token},
			}
		},
		"a registered passkey, read with a bearer": func(_ map[string]any) stateResult {
			s.installContractKey()
			acct := s.person(true)
			older := uuid.New().String()
			newer := uuid.New().String()
			for _, cid := range []string{older, newer} {
				if err := s.env.Users.AddPasskey(s.ctx(), acct.UserID, domain.NewPasskey{
					CredentialID:       cid,
					AAGUID:             uuid.Nil,
					PublicKeySPKI:      []byte{1, 2, 3, 4},
					PublicKeyAlgorithm: -7,
					Counter:            0,
				}); err != nil {
					s.t.Fatalf("add passkey: %v", err)
				}
			}
			backdated := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
			_, _ = s.env.Pool.Exec(s.ctx(), "UPDATE idp_webauthn_credential SET created_at = $1 WHERE credential_id = $2", backdated, older)
			tok, err := s.env.Tokens.ForPublicClient(s.env.Cfg.CLIClient, acct.UserID, acct.Roles)
			if err != nil {
				s.t.Fatalf("mint cli token: %v", err)
			}
			return stateResult{
				params: map[string]string{
					"authorization":     "Bearer " + tok.AccessToken,
					"credentialId":      newer,
					"otherCredentialId": older,
					"userId":            acct.UserID.String(),
				},
				uniqueTokens: []string{tok.AccessToken},
			}
		},
		"a person whose only sign-in is one passkey, calling with a bearer": func(_ map[string]any) stateResult {
			s.installContractKey()
			acct := s.person(true)
			cid := uuid.New().String()
			if err := s.env.Users.AddPasskey(s.ctx(), acct.UserID, domain.NewPasskey{
				CredentialID:       cid,
				AAGUID:             uuid.Nil,
				PublicKeySPKI:      []byte{1, 2, 3, 4},
				PublicKeyAlgorithm: -7,
				Counter:            0,
			}); err != nil {
				s.t.Fatalf("add passkey: %v", err)
			}
			tok, err := s.env.Tokens.ForPublicClient(s.env.Cfg.CLIClient, acct.UserID, acct.Roles)
			if err != nil {
				s.t.Fatalf("mint cli token: %v", err)
			}
			return stateResult{
				params: map[string]string{
					"authorization": "Bearer " + tok.AccessToken,
					"credentialId":  cid,
					"userId":        acct.UserID.String(),
				},
				uniqueTokens: []string{tok.AccessToken},
			}
		},
		"a database service client": func(_ map[string]any) stateResult {
			h := randHex4()
			cid := "contract-" + h
			if _, err := s.env.ServiceClients.Create(s.ctx(), cid, stateCaller); err != nil {
				s.t.Fatalf("create service client: %v", err)
			}
			return stateResult{params: cloneWith(s.caller(), "clientId", cid), uniqueTokens: []string{h}}
		},
		"a service client that states public endpoints": func(_ map[string]any) stateResult {
			h := randHex4()
			cid := "contract-" + h
			if _, err := s.env.ServiceClients.Create(s.ctx(), cid, stateCaller); err != nil {
				s.t.Fatalf("create service client: %v", err)
			}
			if _, err := s.env.ServiceClients.ReplacePublicEndpoints(s.ctx(), cid, stateCaller, publicgrant.Grant{
				Host:   publicgrant.Host("contract", s.env.Cfg.Domain),
				Issuer: true,
				Paths: []publicgrant.Path{
					{Path: "/join", Access: publicgrant.AccessOpen, Cookies: []string{"state"}},
					{Path: "/files", Access: publicgrant.AccessKey},
				},
			}); err != nil {
				s.t.Fatalf("state public endpoints: %v", err)
			}
			return stateResult{params: cloneWith(s.caller(), "clientId", cid), uniqueTokens: []string{h}}
		},
		"a database service client, read by an admin signed in to the CLI": func(_ map[string]any) stateResult {
			h := randHex4()
			cid := "contract-" + h
			if _, err := s.env.ServiceClients.Create(s.ctx(), cid, stateCaller); err != nil {
				s.t.Fatalf("create service client: %v", err)
			}
			adm := s.adminBearer()
			return stateResult{
				params:       cloneWith(adm.params, "clientId", cid),
				uniqueTokens: append(adm.uniqueTokens, h),
			}
		},
		"no service client with the given id": func(_ map[string]any) stateResult {
			h := randHex4()
			return stateResult{params: cloneWith(s.caller(), "clientId", "contract-"+h), uniqueTokens: []string{h}}
		},
		"a service client nothing claims": func(_ map[string]any) stateResult {
			return s.unclaimedServiceClients(false)
		},
		"a service client nothing claims, calling with its bearer": func(_ map[string]any) stateResult {
			return s.unclaimedServiceClients(true)
		},
		"a service client calling its peers": func(_ map[string]any) stateResult {
			return stateResult{params: cloneWith(s.caller(), "audience", stateAudience)}
		},
		"a service client presenting a wrong secret": func(_ map[string]any) stateResult {
			return stateResult{params: map[string]string{
				"authorization":  basicAuthHeader(stateCaller, "not-"+stateCallerSecret),
				"callerClientId": stateCaller,
				"audience":       stateAudience,
			}}
		},
		"an authorization code issued to the CLI": func(stated map[string]any) stateResult {
			return s.authCodeState(s.env.Cfg.CLIClient, stateRedirectURI, stated)
		},
		"an authorization code issued to the CLI for the connect page": func(stated map[string]any) stateResult {
			return s.authCodeState(s.env.Cfg.CLIClient, stateCLIPageURI, stated)
		},
		"an authorization code issued to the git client": func(stated map[string]any) stateResult {
			return s.authCodeState(s.env.Cfg.WorkstationClient, stateRedirectURI, stated)
		},
		"an authorization code issued to the android app": func(stated map[string]any) stateResult {
			return s.authCodeState(s.env.Cfg.AndroidClient, config.AndroidRedirectURI, stated)
		},
		"a session to refresh": func(stated map[string]any) stateResult {
			return s.refreshState(s.env.Cfg.CLIClient, stated)
		},
		"a git session to refresh": func(stated map[string]any) stateResult {
			return s.refreshState(s.env.Cfg.WorkstationClient, stated)
		},
		"an android app session to refresh": func(stated map[string]any) stateResult {
			return s.refreshState(s.env.Cfg.AndroidClient, stated)
		},
		"a signed-in person opening the android app": func(stated map[string]any) stateResult {
			return s.openingAndroid(stated)
		},
		"a signed-in person opening the android app without a peer id": func(stated map[string]any) stateResult {
			return s.openingAndroid(stated)
		},
		"a person signed in on the android app": func(_ map[string]any) stateResult {
			acct := s.person(true)
			family := s.signInPublic(s.env.Cfg.AndroidClient, acct.UserID)
			opened, err := s.env.Sessions.Open(s.ctx(), acct, nil)
			if err != nil {
				s.t.Fatalf("open session: %v", err)
			}
			return stateResult{
				params: map[string]string{
					"sessionToken": opened.Token,
					"familyId":     family.String(),
					"peerId":       statePeerID,
					"userId":       acct.UserID.String(),
				},
				uniqueTokens: []string{opened.Token},
			}
		},
		"no session with the given refresh token": func(_ map[string]any) stateResult {
			return stateResult{params: map[string]string{
				"clientId":     s.env.Cfg.CLIClient.ID,
				"refreshToken": "contract-unknown-refresh-token",
			}}
		},
		"an admin signed in to the CLI": func(_ map[string]any) stateResult {
			// Clear all other users so GET /idp/api/users is deterministic.
			// The last admin cannot be deleted, so nobody is one meanwhile.
			_, _ = s.env.Pool.Exec(s.ctx(), "DELETE FROM idp_user_role")
			existing, _ := s.env.Users.List(s.ctx())
			for _, u := range existing {
				_ = s.env.Users.Delete(s.ctx(), u.Username, nil, "test")
			}
			adm := s.adminBearer()
			other := s.person(true)
			return stateResult{
				params:       cloneWith(adm.params, "username", other.Username),
				uniqueTokens: adm.uniqueTokens,
			}
		},
		"an admin signed in to the CLI making an invitation that connects a device": func(_ map[string]any) stateResult {
			s.env.Handler.Door.PublicOrigin = s.publicDoorURL
			return s.adminBearer()
		},
		"a person without the admin role signed in to the CLI": func(_ map[string]any) stateResult {
			s.installContractKey()
			acct := s.person(false)
			tok, err := s.env.Tokens.ForPublicClient(s.env.Cfg.CLIClient, acct.UserID, acct.Roles)
			if err != nil {
				s.t.Fatalf("mint non-admin cli token: %v", err)
			}
			return stateResult{
				params:       map[string]string{"authorization": "Bearer " + tok.AccessToken, "userId": acct.UserID.String()},
				uniqueTokens: []string{tok.AccessToken},
			}
		},
		"an open invitation, read by an admin signed in to the CLI": func(_ map[string]any) stateResult {
			adm := s.adminBearer()
			mint, err := s.env.RegisterTokens.Mint(s.ctx(), "user:"+adm.params["userId"], domain.RegisterTokenTTL)
			if err != nil {
				s.t.Fatalf("mint register token: %v", err)
			}
			id := mint.ID.String()
			return stateResult{params: cloneWith(adm.params, "id", id), uniqueTokens: append(adm.uniqueTokens, id)}
		},
		// Of a user who is no admin: whoever has an account may connect their own devices.
		"a token for a device, read by its user signed in to the CLI": func(_ map[string]any) stateResult {
			s.installContractKey()
			acct := s.person(false)
			tok, err := s.env.Tokens.ForPublicClient(s.env.Cfg.CLIClient, acct.UserID, acct.Roles)
			if err != nil {
				s.t.Fatalf("mint cli token: %v", err)
			}
			mint, err := s.env.RegisterTokens.MintDevice(s.ctx(), "user:"+acct.UserID.String(), domain.RegisterTokenTTL, acct.UserID)
			if err != nil {
				s.t.Fatalf("mint device token: %v", err)
			}
			id := mint.ID.String()
			return stateResult{
				params:       map[string]string{"authorization": "Bearer " + tok.AccessToken, "userId": acct.UserID.String(), "id": id},
				uniqueTokens: []string{tok.AccessToken, id},
			}
		},
		"an open invitation that connects a device": func(_ map[string]any) stateResult {
			mint, err := s.env.RegisterTokens.MintConnecting(s.ctx(), stateCaller, domain.RegisterTokenTTL)
			if err != nil {
				s.t.Fatalf("mint invitation: %v", err)
			}
			return stateResult{params: map[string]string{"token": mint.Token}, uniqueTokens: []string{mint.Token}}
		},
		"an open invitation whose device joined": func(_ map[string]any) stateResult {
			mint, err := s.env.RegisterTokens.MintConnecting(s.ctx(), stateCaller, domain.RegisterTokenTTL)
			if err != nil {
				s.t.Fatalf("mint invitation: %v", err)
			}
			const key = "AAAABgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAc="
			bound, err := s.env.RegisterTokens.BindDevice(s.ctx(), mint.Token, key, "phone")
			if err == nil {
				err = s.env.RegisterTokens.MarkJoined(s.ctx(), bound.ID, key)
			}
			if err != nil {
				s.t.Fatalf("join: %v", err)
			}
			h := randHex4()
			return stateResult{
				params:       map[string]string{"token": mint.Token, "username": "contract-" + h},
				uniqueTokens: []string{mint.Token, h},
			}
		},
		"no user with the given name": func(_ map[string]any) stateResult {
			adm := s.adminBearer()
			return stateResult{params: cloneWith(adm.params, "username", "contract-unknown-user"), uniqueTokens: adm.uniqueTokens}
		},
		"a person, listed by a service client calling with its bearer": func(_ map[string]any) stateResult {
			s.installContractKey()
			acct := s.person(false)
			c, _, ok, _ := s.env.ServiceClients.Authenticate(s.ctx(), stateCaller, stateCallerSecret)
			if !ok {
				s.t.Fatal("authenticate caller")
			}
			tok, err := s.env.Tokens.ForClient(s.ctx(), c)
			if err != nil {
				s.t.Fatalf("mint caller bearer: %v", err)
			}
			return stateResult{
				params:       map[string]string{"authorization": "Bearer " + tok.AccessToken, "userId": acct.UserID.String()},
				uniqueTokens: []string{tok.AccessToken},
			}
		},
		"an unspent register token": func(_ map[string]any) stateResult {
			mint, err := s.env.RegisterTokens.Mint(s.ctx(), stateCaller, domain.RegisterTokenTTL)
			if err != nil {
				s.t.Fatalf("mint register token: %v", err)
			}
			h := randHex4()
			return stateResult{
				params:       map[string]string{"token": mint.Token, "username": "contract-" + h},
				uniqueTokens: []string{mint.Token, h},
			}
		},
		"an open register token, read by an admin signed in to the CLI": func(_ map[string]any) stateResult {
			return s.adminReading(s.registerTokenID(false))
		},
		"a register token a person registered with, read by an admin signed in to the CLI": func(_ map[string]any) stateResult {
			return s.adminReading(s.registerTokenID(true))
		},
		"no register token with the given id, read by an admin signed in to the CLI": func(_ map[string]any) stateResult {
			return s.adminReading(uuid.New())
		},
		"a service client that may not use register tokens, calling with its bearer": func(_ map[string]any) stateResult {
			s.installContractKey()
			c, _, ok, _ := s.env.ServiceClients.Authenticate(s.ctx(), stateCaller, stateCallerSecret)
			if !ok {
				s.t.Fatal("authenticate caller")
			}
			tok, err := s.env.Tokens.ForClient(s.ctx(), c)
			if err != nil {
				s.t.Fatalf("mint caller bearer: %v", err)
			}
			id := s.registerTokenID(false)
			return stateResult{
				params: map[string]string{
					"authorization":  "Bearer " + tok.AccessToken,
					"callerClientId": stateCaller,
					"id":             id.String(),
				},
				uniqueTokens: []string{tok.AccessToken},
			}
		},
		"no register token with the given value": func(_ map[string]any) stateResult {
			h := randHex4()
			return stateResult{
				params:       map[string]string{"token": "contract-unknown-register-token", "username": "contract-" + h},
				uniqueTokens: []string{h},
			}
		},
		"a person with a password": func(_ map[string]any) stateResult {
			acct := s.person(true)
			if err := s.env.Users.SetPassword(s.ctx(), acct.UserID, statePassword); err != nil {
				s.t.Fatalf("set password: %v", err)
			}
			return stateResult{params: map[string]string{
				"username": acct.Username,
				"password": statePassword,
				"userId":   acct.UserID.String(),
			}}
		},
		"a browser returning to a platform host": func(_ map[string]any) stateResult {
			return stateResult{params: map[string]string{
				"returnHost": stateReturnHost,
				"returnPath": stateReturnPath,
			}}
		},
		"a person signed in to the CLI and to git": func(_ map[string]any) stateResult {
			acct := s.person(true)
			older := s.signInPublic(s.env.Cfg.CLIClient, acct.UserID)
			newer := s.signInPublic(s.env.Cfg.WorkstationClient, acct.UserID)
			backdated := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
			_, _ = s.env.Pool.Exec(s.ctx(), "UPDATE idp_workstation_refresh_token SET created_at = $1 WHERE family_id = $2", backdated, older)
			opened, err := s.env.Sessions.Open(s.ctx(), acct, nil)
			if err != nil {
				s.t.Fatalf("open session: %v", err)
			}
			return stateResult{
				params: map[string]string{
					"sessionToken":  opened.Token,
					"familyId":      newer.String(),
					"otherFamilyId": older.String(),
					"userId":        acct.UserID.String(),
				},
				uniqueTokens: []string{opened.Token},
			}
		},
		"a person signed in to the CLI and to git, read with a bearer": func(_ map[string]any) stateResult {
			s.installContractKey()
			acct := s.person(true)
			older := s.signInPublic(s.env.Cfg.CLIClient, acct.UserID)
			newer := s.signInPublic(s.env.Cfg.WorkstationClient, acct.UserID)
			backdated := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
			_, _ = s.env.Pool.Exec(s.ctx(), "UPDATE idp_workstation_refresh_token SET created_at = $1 WHERE family_id = $2", backdated, older)
			tok, err := s.env.Tokens.ForPublicClient(s.env.Cfg.CLIClient, acct.UserID, acct.Roles)
			if err != nil {
				s.t.Fatalf("mint cli token: %v", err)
			}
			return stateResult{
				params: map[string]string{
					"authorization": "Bearer " + tok.AccessToken,
					"familyId":      newer.String(),
					"otherFamilyId": older.String(),
					"userId":        acct.UserID.String(),
				},
				uniqueTokens: []string{tok.AccessToken},
			}
		},
		"a token-exchange actor exchanging a person's token": func(_ map[string]any) stateResult {
			auth := s.ensureExchangeActor()
			sub := s.personsToken()
			return stateResult{
				params:       map[string]string{"authorization": auth, "callerClientId": stateExchangeActor, "subjectToken": sub},
				uniqueTokens: []string{sub},
			}
		},
		"a token-exchange actor exchanging a commissioned token": func(_ map[string]any) stateResult {
			auth := s.ensureExchangeActor()
			rec, err := s.env.CommissionedTokens.Commission(s.ctx(), stateCaller, stateContextKind, stateContextID, nil, nil, nil, nil)
			if err != nil {
				s.t.Fatalf("commission token: %v", err)
			}
			return stateResult{
				params:       map[string]string{"authorization": auth, "callerClientId": stateExchangeActor, "subjectToken": rec.Token},
				uniqueTokens: []string{rec.Token[len(idpcrypto.TokenValuePrefix):]},
			}
		},
		"a client that is no token-exchange actor": func(_ map[string]any) stateResult {
			sub := s.personsToken()
			return stateResult{
				params:       map[string]string{"authorization": callerAuth(), "callerClientId": stateCaller, "subjectToken": sub},
				uniqueTokens: []string{sub},
			}
		},
		"a token-exchange actor exchanging an exchanged token": func(_ map[string]any) stateResult {
			auth := s.ensureExchangeActor()
			sub := s.personsToken()
			actor, _, ok, _ := s.env.ServiceClients.Authenticate(s.ctx(), stateExchangeActor, stateExchangeSecret)
			if !ok {
				s.t.Fatal("authenticate exchange actor")
			}
			exchanged, _, err := s.env.Tokens.Exchanged(s.ctx(), actor, sub, s.env.CommissionedTokens)
			if err != nil {
				s.t.Fatalf("exchange token: %v", err)
			}
			return stateResult{
				params:       map[string]string{"authorization": auth, "callerClientId": stateExchangeActor, "subjectToken": exchanged.AccessToken},
				uniqueTokens: []string{exchanged.AccessToken},
			}
		},
		// Commissioners
		"a ci runner being commissioned": func(_ map[string]any) stateResult {
			return s.commissioning("runnerId", uuid.New().String())
		},
		"a ci runner's registration token being commissioned": func(_ map[string]any) stateResult {
			return s.commissioning("runnerId", uuid.New().String())
		},
		"a ci run's token being commissioned": func(_ map[string]any) stateResult {
			return s.commissioning("runId", uuid.New().String(), "gitRef", stateGitRef)
		},
		"a ci run's token being commissioned without a Git scope": func(_ map[string]any) stateResult {
			return s.commissioning("runId", uuid.New().String())
		},
		"a release checkout's read token being commissioned": func(_ map[string]any) stateResult {
			return s.commissioning("contextId", stateReleaseCtxID, "projectId", uuid.New().String(), "repositoryId", uuid.New().String())
		},
		"a release step's token being commissioned to read one repository": func(_ map[string]any) stateResult {
			return s.commissioning("contextId", stateReleaseCtxID, "projectId", uuid.New().String(), "repositoryId", uuid.New().String())
		},
		"a release step's token being commissioned to expire": func(_ map[string]any) stateResult {
			return s.commissioning("contextId", stateReleaseCtxID, "projectId", uuid.New().String())
		},
		"a release step's token being commissioned to push its automation branch": func(_ map[string]any) stateResult {
			return s.commissioning("contextId", stateReleaseCtxID, "projectId", uuid.New().String(), "gitRef", stateReleaseAutoRef)
		},
		"a workspace's client being commissioned": func(_ map[string]any) stateResult {
			return s.commissioning("workspaceId", stateWorkspaceID, "projectId", uuid.New().String(), "gitRef", stateGitRef)
		},
		"a workspace's client being commissioned to push nothing": func(_ map[string]any) stateResult {
			return s.commissioning("workspaceId", stateWorkspaceID, "projectId", uuid.New().String(), "gitRef", stateGitRef)
		},
		"a workspace's token being commissioned": func(_ map[string]any) stateResult {
			return s.commissioning("workspaceId", stateWorkspaceID, "projectId", uuid.New().String(), "gitRef", stateGitRef)
		},
		"a workspace's token being commissioned to push nothing": func(_ map[string]any) stateResult {
			return s.commissioning("workspaceId", stateWorkspaceID, "projectId", uuid.New().String(), "gitRef", stateGitRef)
		},
		"a workspace's client whose stated Git refs are refused": func(_ map[string]any) stateResult {
			return s.commissioning("workspaceId", stateWorkspaceID, "projectId", uuid.New().String(), "refusedGitRef", stateRefusedGitRef)
		},
		"a workspace's token whose stated Git refs are refused": func(_ map[string]any) stateResult {
			return s.commissioning("workspaceId", stateWorkspaceID, "projectId", uuid.New().String(), "refusedGitRef", stateRefusedGitRef)
		},
		"an agent's token being commissioned": func(_ map[string]any) stateResult {
			return s.commissioning("agentId", uuid.New().String(), "projectId", uuid.New().String(), "gitRef", stateGitRef)
		},
		"an agent's token being commissioned to push nothing": func(_ map[string]any) stateResult {
			return s.commissioning("agentId", uuid.New().String(), "projectId", uuid.New().String(), "gitRef", stateGitRef)
		},
		"an agent's token whose stated Git refs are refused": func(_ map[string]any) stateResult {
			return s.commissioning("agentId", uuid.New().String(), "projectId", uuid.New().String(), "refusedGitRef", stateRefusedGitRef)
		},
		// The consumer may state the person in its request: they are there, whoever it is.
		"an agent's token being commissioned for its person": func(stated map[string]any) stateResult {
			person := uuid.New()
			if v, ok := statedStr(stated, "userId"); ok {
				person = uuid.MustParse(v)
			}
			if _, err := s.env.Pool.Exec(s.ctx(), "INSERT INTO idp_user (id, username, created_at) VALUES ($1, $2, now()) ON CONFLICT (id) DO NOTHING",
				person, "contract-"+person.String()); err != nil {
				s.t.Fatalf("seed the person: %v", err)
			}
			return s.commissioning("agentId", uuid.New().String(), "projectId", uuid.New().String(), "userId", person.String())
		},
		"an agent's token being commissioned for a person who was deleted": func(stated map[string]any) stateResult {
			person := uuid.New()
			if v, ok := statedStr(stated, "userId"); ok {
				person = uuid.MustParse(v)
			}
			if _, err := s.env.Pool.Exec(s.ctx(), "DELETE FROM idp_user WHERE id = $1", person); err != nil {
				s.t.Fatalf("remove the person: %v", err)
			}
			return s.commissioning("agentId", uuid.New().String(), "projectId", uuid.New().String(), "userId", person.String())
		},
		"a workspace runner being commissioned": func(_ map[string]any) stateResult {
			return s.commissioning("runnerId", uuid.New().String())
		},
		"a workspace runner's registration token being commissioned": func(_ map[string]any) stateResult {
			return s.commissioning("runnerId", uuid.New().String())
		},
		"a refinement's client being commissioned": func(_ map[string]any) stateResult {
			return s.commissioning("refinementId", stateRefinementID, "projectId", uuid.New().String())
		},
		"a front desk's token being commissioned": func(_ map[string]any) stateResult {
			return s.commissioning("projectId", uuid.New().String())
		},
		"a project agent's token being commissioned": func(_ map[string]any) stateResult {
			_, _ = s.env.Pool.Exec(s.ctx(), "DELETE FROM idp_token WHERE subject = $1 AND owner <> $2", stateProjectAgentSub, stateCaller)
			return s.commissioning("contextId", stateProjectAgentCtx, "projectId", uuid.New().String())
		},
	}
	out := make(map[string]func(map[string]any) stateResult, len(m))
	for name, fn := range m {
		fn := fn
		out[name] = func(stated map[string]any) stateResult {
			s.env.Handler.Door.PublicOrigin = ""
			return fn(stated)
		}
	}
	return out
}

func (s *states) pactHandlers() map[string]func(map[string]any) map[string]string {
	all := s.all()
	out := make(map[string]func(map[string]any) map[string]string, len(all))
	for name, fn := range all {
		fn := fn
		out[name] = func(stated map[string]any) map[string]string {
			return fn(stated).params
		}
	}
	return out
}

// adminReading is an admin signed in to the CLI, with a register token id to read.
func (s *states) adminReading(id uuid.UUID) stateResult {
	adm := s.adminBearer()
	return stateResult{params: cloneWith(adm.params, "id", id.String()), uniqueTokens: append(adm.uniqueTokens, id.String())}
}

// registerTokenID mints a register token and, when spent,
// spends it on a freshly seeded person; it answers the token's id.
func (s *states) registerTokenID(spent bool) uuid.UUID {
	ctx := s.ctx()
	mint, err := s.env.RegisterTokens.Mint(ctx, stateCaller, domain.RegisterTokenTTL)
	if err != nil {
		s.t.Fatalf("mint register token: %v", err)
	}
	if spent {
		acct := s.person(false)
		now := time.Now().UTC().Truncate(time.Microsecond)
		if _, err := store.New(s.env.Pool).ConsumeRegisterToken(ctx, store.ConsumeRegisterTokenParams{
			ID:              pgtype.UUID{Bytes: mint.ID, Valid: true},
			Now:             pgtype.Timestamptz{Time: now, Valid: true},
			CreatedUserID:   pgtype.UUID{Bytes: acct.UserID, Valid: true},
			CreatedUsername: &acct.Username,
		}); err != nil {
			s.t.Fatalf("spend register token: %v", err)
		}
	}
	return mint.ID
}

func (s *states) unclaimedServiceClients(withBearer bool) stateResult {
	ctx := s.ctx()
	adopted := adoptedClients()
	list, _ := s.env.ServiceClients.List(ctx)
	for _, sc := range list {
		if _, keep := adopted[sc.ClientID]; !keep {
			_ = s.env.ServiceClients.Delete(ctx, sc.ClientID, "")
		}
	}
	h := randHex4()
	claimed := "contract-claimed-" + h
	unclaimed := "contract-unclaimed-" + h
	if _, err := s.env.ServiceClients.Create(ctx, claimed, stateCaller); err != nil {
		s.t.Fatalf("create claimed: %v", err)
	}
	if _, err := s.env.ServiceClients.Create(ctx, unclaimed, stateCaller); err != nil {
		s.t.Fatalf("create unclaimed: %v", err)
	}
	old := time.Now().UTC().Add(-domain.UnclaimedGCGrace - time.Hour).Truncate(time.Microsecond)
	_, _ = s.env.Pool.Exec(ctx, "UPDATE idp_service_client SET created_at = $1 WHERE client_id IN ($2, $3)", old, claimed, unclaimed)
	_ = s.env.ServiceClients.Reload(ctx)

	params := cloneWith(s.caller(), "claimedClientId", claimed, "unclaimedClientId", unclaimed)
	unique := []string{h}
	if withBearer {
		s.installContractKey()
		c, _, ok, _ := s.env.ServiceClients.Authenticate(ctx, stateCaller, stateCallerSecret)
		if !ok {
			s.t.Fatal("authenticate caller")
		}
		tok, err := s.env.Tokens.ForClient(s.ctx(), c)
		if err != nil {
			s.t.Fatalf("mint caller bearer: %v", err)
		}
		params["authorization"] = "Bearer " + tok.AccessToken
		unique = append(unique, tok.AccessToken)
	}
	return stateResult{params: params, uniqueTokens: unique}
}

// peerFor is the peer a state binds pc's sign-in to: statePeerID for
// qits-android (or the peerId a pact states), nil for every other client.
func (s *states) peerFor(pc config.PublicClient, stated map[string]any) *uuid.UUID {
	if pc.Kind != config.PublicClientAndroid {
		return nil
	}
	raw := statePeerID
	if v, ok := statedStr(stated, "peerId"); ok {
		raw = v
	}
	id, err := uuid.Parse(raw)
	if err != nil {
		s.t.Fatalf("stated peerId %q: %v", raw, err)
	}
	return &id
}

func peerParam(params map[string]string, peer *uuid.UUID) map[string]string {
	if peer != nil {
		params["peerId"] = peer.String()
	}
	return params
}

func pgPeer(peer *uuid.UUID) pgtype.UUID {
	if peer == nil {
		return pgtype.UUID{}
	}
	return pgtype.UUID{Bytes: *peer, Valid: true}
}

func (s *states) authCodeState(pc config.PublicClient, fallbackURI string, stated map[string]any) stateResult {
	acct := s.person(true)
	peer := s.peerFor(pc, stated)
	if code, ok := statedStr(stated, "code"); ok {
		redir := fallbackURI
		if v, ok := statedStr(stated, "redirectUri"); ok {
			redir = v
		}
		verifier := stateCodeVerifier
		if v, ok := statedStr(stated, "codeVerifier"); ok {
			verifier = v
		}
		now := time.Now().UTC().Truncate(time.Microsecond)
		_, _ = s.env.Pool.Exec(s.ctx(), "DELETE FROM idp_authorization_code WHERE code_hash = $1", idpcrypto.HashSecret(code))
		if err := store.New(s.env.Pool).InsertAuthorizationCode(s.ctx(), store.InsertAuthorizationCodeParams{
			ID:            pgtype.UUID{Bytes: uuid.New(), Valid: true},
			CodeHash:      idpcrypto.HashSecret(code),
			ClientID:      pc.ID,
			UserID:        pgtype.UUID{Bytes: acct.UserID, Valid: true},
			RedirectUri:   redir,
			CodeChallenge: s256(verifier),
			CreatedAt:     pgtype.Timestamptz{Time: now, Valid: true},
			ExpiresAt:     pgtype.Timestamptz{Time: now.Add(pc.CodeTTL), Valid: true},
			PeerID:        pgPeer(peer),
		}); err != nil {
			s.t.Fatalf("seed stated auth code: %v", err)
		}
		return stateResult{params: peerParam(map[string]string{
			"clientId":     pc.ID,
			"code":         code,
			"codeVerifier": verifier,
			"redirectUri":  redir,
		}, peer)}
	}
	code, err := s.env.Workstations.Authorize(s.ctx(), pc, acct.UserID, fallbackURI, s256(stateCodeVerifier), peer)
	if err != nil {
		s.t.Fatalf("authorize code: %v", err)
	}
	return stateResult{
		params: peerParam(map[string]string{
			"clientId":     pc.ID,
			"code":         code,
			"codeVerifier": stateCodeVerifier,
			"redirectUri":  fallbackURI,
		}, peer),
		uniqueTokens: []string{code},
	}
}

func (s *states) refreshState(pc config.PublicClient, stated map[string]any) stateResult {
	acct := s.person(true)
	peer := s.peerFor(pc, stated)
	redirect := stateRedirectURI
	if pc.Kind == config.PublicClientAndroid {
		redirect = config.AndroidRedirectURI
	}
	var refreshToken string
	if rt, ok := statedStr(stated, "refreshToken"); ok {
		now := time.Now().UTC().Truncate(time.Microsecond)
		var absolute pgtype.Timestamptz
		if peer != nil {
			absolute = pgtype.Timestamptz{Time: now.Add(s.env.Cfg.DeviceAbsoluteTTL), Valid: true}
		}
		_, _ = s.env.Pool.Exec(s.ctx(), "DELETE FROM idp_workstation_refresh_token WHERE token_hash = $1", idpcrypto.HashSecret(rt))
		if err := store.New(s.env.Pool).InsertRefreshToken(s.ctx(), store.InsertRefreshTokenParams{
			ID:                pgtype.UUID{Bytes: uuid.New(), Valid: true},
			FamilyID:          pgtype.UUID{Bytes: uuid.New(), Valid: true},
			ClientID:          pc.ID,
			TokenHash:         idpcrypto.HashSecret(rt),
			UserID:            pgtype.UUID{Bytes: acct.UserID, Valid: true},
			CreatedAt:         pgtype.Timestamptz{Time: now, Valid: true},
			ExpiresAt:         pgtype.Timestamptz{Time: now.Add(24 * time.Hour), Valid: true},
			AbsoluteExpiresAt: absolute,
			PeerID:            pgPeer(peer),
		}); err != nil {
			s.t.Fatalf("seed stated refresh token: %v", err)
		}
		refreshToken = rt
	} else {
		code, err := s.env.Workstations.Authorize(s.ctx(), pc, acct.UserID, redirect, s256(stateCodeVerifier), peer)
		if err != nil {
			s.t.Fatalf("authorize: %v", err)
		}
		grant, _, err := s.env.Workstations.ExchangeCode(s.ctx(), pc, code, redirect, stateCodeVerifier)
		if err != nil {
			s.t.Fatalf("exchange: %v", err)
		}
		refreshToken = grant.RefreshToken
	}
	params := map[string]string{
		"clientId":     pc.ID,
		"refreshToken": refreshToken,
	}
	if pc.Kind == config.PublicClientWorkstation {
		params["audience"] = stateAudience
	}
	return stateResult{params: peerParam(params, peer), uniqueTokens: []string{refreshToken}}
}

// openingAndroid is a browser session about to authorize the qits-android
// client, with every authorize parameter but state.
func (s *states) openingAndroid(stated map[string]any) stateResult {
	acct := s.person(true)
	opened, err := s.env.Sessions.Open(s.ctx(), acct, nil)
	if err != nil {
		s.t.Fatalf("open session: %v", err)
	}
	return stateResult{
		params: map[string]string{
			"sessionToken":  opened.Token,
			"clientId":      s.env.Cfg.AndroidClient.ID,
			"redirectUri":   config.AndroidRedirectURI,
			"codeChallenge": s256(stateCodeVerifier),
			"peerId":        s.peerFor(s.env.Cfg.AndroidClient, stated).String(),
		},
		uniqueTokens: []string{opened.Token},
	}
}

func (s *states) signInPublic(pc config.PublicClient, userID uuid.UUID) uuid.UUID {
	redirect := stateRedirectURI
	if pc.Kind == config.PublicClientAndroid {
		redirect = config.AndroidRedirectURI
	}
	code, err := s.env.Workstations.Authorize(s.ctx(), pc, userID, redirect, s256(stateCodeVerifier), s.peerFor(pc, nil))
	if err != nil {
		s.t.Fatalf("authorize: %v", err)
	}
	grant, _, err := s.env.Workstations.ExchangeCode(s.ctx(), pc, code, redirect, stateCodeVerifier)
	if err != nil {
		s.t.Fatalf("exchange: %v", err)
	}
	var fid uuid.UUID
	err = s.env.Pool.QueryRow(s.ctx(), "SELECT family_id FROM idp_workstation_refresh_token WHERE token_hash = $1",
		idpcrypto.HashSecret(grant.RefreshToken)).Scan(&fid)
	if err != nil {
		s.t.Fatalf("lookup family_id: %v", err)
	}
	return fid
}

func statedStr(stated map[string]any, key string) (string, bool) {
	if stated == nil {
		return "", false
	}
	if inner, ok := stated["params"].(map[string]any); ok {
		stated = inner
	}
	v, ok := stated[key]
	if !ok || v == nil {
		return "", false
	}
	str := fmt.Sprint(v)
	return str, str != ""
}
