package domain

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"qits.wohlben.eu/qits-idp-goservice/internal/config"
	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/store"
	"qits.wohlben.eu/qits-integrations-golib/db"
	"qits.wohlben.eu/qits-integrations-golib/ids"
	"qits.wohlben.eu/qits-integrations-golib/publicgrant"
)

// CommissionedTokenRecord is the domain representation of an idp_token row.
type CommissionedTokenRecord struct {
	TokenID     uuid.UUID
	Token       string // only populated on Commission
	Subject     string
	Owner       string
	ContextKind string
	ContextID   string
	Claims      map[string]string
	GitRefs     []string // nil = omitted
	CreatedAt   time.Time
	ExpiresAt   *time.Time
	UserID      *uuid.UUID // the person the agent works for; nil = the token names nobody
}

// CommissionedTokens manages opaque qits_tok_* commissioned bearer tokens.
type CommissionedTokens struct {
	pool *db.Pool
	cfg  config.Config
}

func NewCommissionedTokens(pool *db.Pool, cfg config.Config) *CommissionedTokens {
	return &CommissionedTokens{pool: pool, cfg: cfg}
}

// Commission mints a token. userID is the person the agent works for, if any: the token ends when they
// are deleted, and gets no right from them.
func (c *CommissionedTokens) Commission(
	ctx context.Context,
	owner, contextKind, contextID string,
	claims map[string]string,
	gitRefs []string,
	expiresIn *int64,
	userID *uuid.UUID,
) (CommissionedTokenRecord, error) {
	contextKind = strings.TrimSpace(contextKind)
	contextID = strings.TrimSpace(contextID)
	if !idpcrypto.ValidContextKind(contextKind) {
		return CommissionedTokenRecord{}, idpcrypto.InvalidRequest("invalid contextKind")
	}
	if contextID == "" || len(contextID) > idpcrypto.MaxContextIDLength {
		return CommissionedTokenRecord{}, idpcrypto.InvalidRequest("invalid contextId")
	}
	validClaims, err := idpcrypto.ValidateClaims(claims)
	if err != nil {
		return CommissionedTokenRecord{}, err
	}
	validRefs, err := idpcrypto.ValidateGitRefs(gitRefs)
	if err != nil {
		return CommissionedTokenRecord{}, err
	}
	if contextKind == idpcrypto.ContextKindRepoRead {
		if validRefs, err = idpcrypto.ValidateRepoRead(validClaims, validRefs, expiresIn, c.cfg.TokenMaxExpiresInSeconds); err != nil {
			return CommissionedTokenRecord{}, err
		}
	}
	var expiresAt pgtype.Timestamptz
	now := time.Now().UTC().Truncate(time.Microsecond)
	if expiresIn != nil {
		if *expiresIn < 1 || *expiresIn > c.cfg.TokenMaxExpiresInSeconds {
			return CommissionedTokenRecord{}, idpcrypto.InvalidRequest("expiresIn out of range")
		}
		expiresAt = pgtype.Timestamptz{Time: now.Add(time.Duration(*expiresIn) * time.Second), Valid: true}
	}

	rawToken, err := idpcrypto.MintOpaqueToken()
	if err != nil {
		return CommissionedTokenRecord{}, err
	}
	tokenHash := idpcrypto.HashSecret(rawToken)

	if contextKind == "project-agent" {
		if !idpcrypto.ValidFixedSubjectContextID(contextID) {
			return CommissionedTokenRecord{}, idpcrypto.InvalidRequest("invalid contextId for project-agent")
		}
		subject := idpcrypto.TokenSubjectPrefix + contextKind + "-" + contextID
		row, err := c.rotateOrInsertFixed(ctx, owner, subject, tokenHash, contextKind, contextID, validClaims, validRefs, now, expiresAt, toOptionalPGUUID(userID))
		if err != nil {
			return CommissionedTokenRecord{}, noSuchPerson(err)
		}
		rec := toCommissionedTokenRecord(row)
		rec.Token = rawToken
		return rec, nil
	}

	tail, err := idpcrypto.RandomBytes(16)
	if err != nil {
		return CommissionedTokenRecord{}, err
	}
	subject := fmt.Sprintf("%s%s-%s-%s", idpcrypto.TokenSubjectPrefix, contextKind, idpcrypto.Slug(contextID), tail)
	row, err := store.New(c.pool).InsertCommissionedToken(ctx, store.InsertCommissionedTokenParams{
		ID:          toPGUUID(newUUID()),
		Subject:     subject,
		TokenHash:   tokenHash,
		Owner:       owner,
		ContextKind: contextKind,
		ContextID:   contextID,
		Claims:      idpcrypto.FormatClaims(validClaims),
		GitRefs:     idpcrypto.FormatGitRefs(validRefs),
		CreatedAt:   pgtype.Timestamptz{Time: now, Valid: true},
		ExpiresAt:   expiresAt,
		UserID:      toOptionalPGUUID(userID),
	})
	if err != nil {
		return CommissionedTokenRecord{}, noSuchPerson(err)
	}
	rec := toCommissionedTokenRecord(row)
	rec.Token = rawToken
	return rec, nil
}

// noSuchPerson is the refusal of a token for a person who is gone: user_id is the table's only foreign key.
func noSuchPerson(err error) error {
	if isForeignKeyViolation(err) {
		return idpcrypto.Conflict("no such user")
	}
	return err
}

func (c *CommissionedTokens) rotateOrInsertFixed(
	ctx context.Context,
	owner, subject, tokenHash, contextKind, contextID string,
	claims map[string]string,
	gitRefs []string,
	now time.Time,
	expiresAt pgtype.Timestamptz,
	userID pgtype.UUID,
) (store.IdpToken, error) {
	for attempt := 0; attempt < 2; attempt++ {
		row, err := c.tryRotateOrInsertFixed(ctx, owner, subject, tokenHash, contextKind, contextID, claims, gitRefs, now, expiresAt, userID)
		if err == nil {
			return row, nil
		}
		if isUniqueViolation(err) && attempt == 0 {
			continue
		}
		return store.IdpToken{}, err
	}
	return store.IdpToken{}, errors.New("unreachable")
}

func (c *CommissionedTokens) tryRotateOrInsertFixed(
	ctx context.Context,
	owner, subject, tokenHash, contextKind, contextID string,
	claims map[string]string,
	gitRefs []string,
	now time.Time,
	expiresAt pgtype.Timestamptz,
	userID pgtype.UUID,
) (store.IdpToken, error) {
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return store.IdpToken{}, err
	}
	defer tx.Rollback(ctx)
	q := store.New(c.pool).WithTx(tx)

	existing, err := q.GetCommissionedTokenBySubjectForUpdate(ctx, subject)
	if err == nil {
		if existing.Owner != owner {
			if _, ownerErr := q.GetServiceClient(ctx, existing.Owner); ownerErr == nil {
				return store.IdpToken{}, idpcrypto.Conflict("token subject is owned by another service client")
			} else if !errors.Is(ownerErr, pgx.ErrNoRows) {
				return store.IdpToken{}, ownerErr
			}
			// Prior owner service client was deleted/retired; allow reclaiming the fixed-subject token.
		}
		row, err := q.RotateCommissionedToken(ctx, store.RotateCommissionedTokenParams{
			ID:        existing.ID,
			Owner:     owner,
			TokenHash: tokenHash,
			Claims:    idpcrypto.FormatClaims(claims),
			GitRefs:   idpcrypto.FormatGitRefs(gitRefs),
			CreatedAt: pgtype.Timestamptz{Time: now, Valid: true},
			ExpiresAt: expiresAt,
			UserID:    userID,
		})
		if err != nil {
			return store.IdpToken{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return store.IdpToken{}, err
		}
		return row, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return store.IdpToken{}, err
	}
	row, err := q.InsertCommissionedToken(ctx, store.InsertCommissionedTokenParams{
		ID:          toPGUUID(newUUID()),
		Subject:     subject,
		TokenHash:   tokenHash,
		Owner:       owner,
		ContextKind: contextKind,
		ContextID:   contextID,
		Claims:      idpcrypto.FormatClaims(claims),
		GitRefs:     idpcrypto.FormatGitRefs(gitRefs),
		CreatedAt:   pgtype.Timestamptz{Time: now, Valid: true},
		ExpiresAt:   expiresAt,
		UserID:      userID,
	})
	if err != nil {
		return store.IdpToken{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return store.IdpToken{}, err
	}
	return row, nil
}

// Introspect resolves a live opaque qits_tok_* value (no cache).
func (c *CommissionedTokens) Introspect(ctx context.Context, rawToken string) (CommissionedTokenRecord, bool, error) {
	if !strings.HasPrefix(rawToken, idpcrypto.TokenValuePrefix) {
		return CommissionedTokenRecord{}, false, nil
	}
	row, err := store.New(c.pool).GetCommissionedTokenByHash(ctx, idpcrypto.HashSecret(rawToken))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CommissionedTokenRecord{}, false, nil
		}
		return CommissionedTokenRecord{}, false, err
	}
	if row.ExpiresAt.Valid && !row.ExpiresAt.Time.After(time.Now().UTC()) {
		return CommissionedTokenRecord{}, false, nil
	}
	return toCommissionedTokenRecord(row), true, nil
}

// BySubject reads the live token of a subject (no cache).
func (c *CommissionedTokens) BySubject(ctx context.Context, subject string) (CommissionedTokenRecord, bool, error) {
	row, err := store.New(c.pool).GetCommissionedTokenBySubject(ctx, subject)
	if errors.Is(err, pgx.ErrNoRows) {
		return CommissionedTokenRecord{}, false, nil
	}
	if err != nil {
		return CommissionedTokenRecord{}, false, err
	}
	if row.ExpiresAt.Valid && !row.ExpiresAt.Time.After(time.Now().UTC()) {
		return CommissionedTokenRecord{}, false, nil
	}
	return toCommissionedTokenRecord(row), true, nil
}

func (c *CommissionedTokens) ListByOwner(ctx context.Context, owner string) ([]CommissionedTokenRecord, error) {
	rows, err := store.New(c.pool).ListCommissionedTokensByOwner(ctx, owner)
	if err != nil {
		return nil, err
	}
	out := make([]CommissionedTokenRecord, 0, len(rows))
	for _, r := range rows {
		out = append(out, toCommissionedTokenRecord(r))
	}
	return out, nil
}

func (c *CommissionedTokens) ReplaceGitRefs(ctx context.Context, owner string, tokenID uuid.UUID, gitRefs []string) (CommissionedTokenRecord, error) {
	if gitRefs == nil {
		return CommissionedTokenRecord{}, idpcrypto.InvalidRequest("gitRefs is required")
	}
	validRefs, err := idpcrypto.ValidateGitRefs(gitRefs)
	if err != nil {
		return CommissionedTokenRecord{}, err
	}
	// A repo-read token pushes nothing, for its whole life.
	existing, err := store.New(c.pool).GetCommissionedTokenByID(ctx, toPGUUID(tokenID))
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return CommissionedTokenRecord{}, err
	}
	if err == nil && existing.Owner == owner && existing.ContextKind == idpcrypto.ContextKindRepoRead && len(validRefs) > 0 {
		return CommissionedTokenRecord{}, idpcrypto.InvalidRequest("a repo-read token pushes nothing: gitRefs must be empty")
	}
	row, err := store.New(c.pool).UpdateCommissionedTokenGitRefs(ctx, store.UpdateCommissionedTokenGitRefsParams{
		ID:      toPGUUID(tokenID),
		Owner:   owner,
		GitRefs: idpcrypto.FormatGitRefs(validRefs),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CommissionedTokenRecord{}, idpcrypto.NotFound("no such token")
		}
		return CommissionedTokenRecord{}, err
	}
	return toCommissionedTokenRecord(row), nil
}

func (c *CommissionedTokens) Delete(ctx context.Context, caller string, tokenID uuid.UUID) error {
	row, err := store.New(c.pool).GetCommissionedTokenByID(ctx, toPGUUID(tokenID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return idpcrypto.NotFound("no such token")
		}
		return err
	}
	if row.Owner != caller && row.Subject != caller {
		return idpcrypto.NotFound("no such token")
	}
	n, err := store.New(c.pool).DeleteCommissionedToken(ctx, toPGUUID(tokenID))
	if err != nil {
		return err
	}
	if n == 0 {
		return idpcrypto.NotFound("no such token")
	}
	return nil
}

func toCommissionedTokenRecord(r store.IdpToken) CommissionedTokenRecord {
	var exp *time.Time
	if r.ExpiresAt.Valid {
		t := r.ExpiresAt.Time.UTC()
		exp = &t
	}
	var person *uuid.UUID
	if r.UserID.Valid {
		id := fromPGUUID(r.UserID)
		person = &id
	}
	return CommissionedTokenRecord{
		TokenID:     fromPGUUID(r.ID),
		Subject:     r.Subject,
		Owner:       r.Owner,
		ContextKind: r.ContextKind,
		ContextID:   r.ContextID,
		Claims:      idpcrypto.ParseClaims(r.Claims),
		GitRefs:     idpcrypto.ParseGitRefs(r.GitRefs),
		CreatedAt:   r.CreatedAt.Time.UTC(),
		ExpiresAt:   exp,
		UserID:      person,
	}
}

// IssuedToken is a signed RS256 JWT + expiry seconds.
type IssuedToken struct {
	AccessToken string
	ExpiresIn   int64
}

// TokenService mints all 6 JWT types signed with the active RS256 key.
type TokenService struct {
	keys    *SigningKeys
	clients *ServiceClients
	cfg     config.Config
}

func NewTokenService(keys *SigningKeys, clients *ServiceClients, cfg config.Config) *TokenService {
	return &TokenService{keys: keys, clients: clients, cfg: cfg}
}

func (t *TokenService) sign(claims jwt.MapClaims) (string, error) {
	active := t.keys.Active()
	if active == nil {
		return "", errors.New("no active signing key")
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = active.Kid
	return tok.SignedString(active.Private)
}

// ForClient mints a client_credentials JWT for a service or commissioned client. Only a service
// client's states public endpoints and the project of its service, each only when there is one.
func (t *TokenService) ForClient(ctx context.Context, c Client) (IssuedToken, error) {
	now := time.Now().UTC()
	ttl := int64(t.cfg.TokenTTL.Seconds())
	groups := make([]string, 0, len(c.Roles)+1)
	groups = append(groups, c.Roles...)
	groups = append(groups, idpcrypto.SelfRolePrefix+c.ClientID)

	claims := jwt.MapClaims{
		"iss":    t.cfg.Issuer,
		"sub":    c.ClientID,
		"aud":    []string{idpcrypto.PlatformAudience},
		"groups": groups,
		"iat":    now.Unix(),
		"exp":    now.Unix() + ttl,
		"jti":    ids.New().String(),
	}
	if !c.Commissioned {
		claims["project"] = "*"
		published, project := t.clients.Stated(ctx, c.ClientID)
		if published != nil {
			claims[publicgrant.Claim] = published.Normal()
		}
		if project != "" {
			claims[idpcrypto.ServiceProjectClaim] = project
		}
	} else {
		for _, k := range idpcrypto.GrantableClaimNames {
			if v, ok := c.Claims[k]; ok && v != "" {
				claims[k] = v
			}
		}
		claims["context_kind"] = c.ContextKind
		claims["context_id"] = c.ContextID
		if c.GitRefs != nil {
			claims["git_refs"] = c.GitRefs
		}
	}
	signed, err := t.sign(claims)
	if err != nil {
		return IssuedToken{}, err
	}
	return IssuedToken{AccessToken: signed, ExpiresIn: ttl}, nil
}

// ForCommissionedToken mints a short-lived JWT during POST /idp/api/tokens/introspect.
// Returns (token, true, nil) on success or (_, false, nil) if owner no longer exists or remaining < 1s.
// Whether the owner exists may not be known: that is an error, not a dead token.
func (t *TokenService) ForCommissionedToken(ctx context.Context, tok CommissionedTokenRecord) (IssuedToken, bool, error) {
	if exists, err := t.clients.Exists(ctx, tok.Owner); err != nil || !exists {
		return IssuedToken{}, false, err
	}
	now := time.Now().UTC()
	ttl := int64(t.cfg.TokenIntrospectionJWTTTL.Seconds())
	if tok.ExpiresAt != nil {
		rem := int64(math.Floor(tok.ExpiresAt.Sub(now).Seconds()))
		if rem < 1 {
			return IssuedToken{}, false, nil
		}
		if rem < ttl {
			ttl = rem
		}
	}
	baseRoles := idpcrypto.CommissionRoles(tok.ContextKind)
	groups := make([]string, 0, len(baseRoles)+1)
	groups = append(groups, baseRoles...)
	groups = append(groups, idpcrypto.SelfRolePrefix+tok.Subject)

	claims := jwt.MapClaims{
		"iss":          t.cfg.Issuer,
		"sub":          tok.Subject,
		"aud":          []string{idpcrypto.PlatformAudience},
		"groups":       groups,
		"iat":          now.Unix(),
		"exp":          now.Unix() + ttl,
		"jti":          ids.New().String(),
		"context_kind": tok.ContextKind,
		"context_id":   tok.ContextID,
	}
	for _, k := range idpcrypto.GrantableClaimNames {
		if v, ok := tok.Claims[k]; ok && v != "" {
			claims[k] = v
		}
	}
	if tok.GitRefs != nil {
		claims["git_refs"] = tok.GitRefs
	}
	signed, err := t.sign(claims)
	if err != nil {
		return IssuedToken{}, false, err
	}
	return IssuedToken{AccessToken: signed, ExpiresIn: ttl}, true, nil
}

// Exchanged implements RFC 8693 token exchange (non-chained, actor-stamped).
// Accepts either a signed JWT issued by this IDP OR a live opaque qits_tok_* commissioned token.
// Returns (token, subjectKnown, err).
func (t *TokenService) Exchanged(ctx context.Context, actor Client, subjectToken string, commissioned *CommissionedTokens) (IssuedToken, bool, error) {
	if !t.cfg.TokenExchangeActors[actor.ClientID] {
		return IssuedToken{}, true, idpcrypto.UnauthorizedClient("client is not authorized for token exchange")
	}
	now := time.Now().UTC()
	ttl := int64(t.cfg.TokenExchangeTTL.Seconds())

	if strings.HasPrefix(subjectToken, idpcrypto.TokenValuePrefix) {
		if commissioned == nil {
			return IssuedToken{}, false, idpcrypto.InvalidGrant("invalid subject_token")
		}
		rec, found, err := commissioned.Introspect(ctx, subjectToken)
		if err != nil {
			return IssuedToken{}, true, err
		}
		if !found {
			return IssuedToken{}, false, idpcrypto.InvalidGrant("invalid subject_token")
		}
		if exists, err := t.clients.Exists(ctx, rec.Owner); err != nil {
			return IssuedToken{}, true, err
		} else if !exists {
			return IssuedToken{}, false, idpcrypto.InvalidGrant("invalid subject_token")
		}
		if rec.ExpiresAt != nil {
			rem := int64(math.Floor(rec.ExpiresAt.Sub(now).Seconds()))
			if rem < 1 {
				return IssuedToken{}, true, idpcrypto.InvalidGrant("subject_token expired")
			}
			if rem < ttl {
				ttl = rem
			}
		}
		baseRoles := idpcrypto.CommissionRoles(rec.ContextKind)
		groups := make([]string, 0, len(baseRoles)+1)
		groups = append(groups, baseRoles...)
		groups = append(groups, idpcrypto.SelfRolePrefix+rec.Subject)

		out := jwt.MapClaims{
			"iss":          t.cfg.Issuer,
			"sub":          rec.Subject,
			"aud":          []string{idpcrypto.PlatformAudience},
			"groups":       groups,
			"iat":          now.Unix(),
			"exp":          now.Unix() + ttl,
			"jti":          ids.New().String(),
			"context_kind": rec.ContextKind,
			"context_id":   rec.ContextID,
			"act":          map[string]string{"sub": actor.ClientID},
		}
		for _, k := range idpcrypto.GrantableClaimNames {
			if v, ok := rec.Claims[k]; ok && v != "" {
				out[k] = v
			}
		}
		if rec.GitRefs != nil {
			out["git_refs"] = rec.GitRefs
		}
		signed, err := t.sign(out)
		if err != nil {
			return IssuedToken{}, true, err
		}
		return IssuedToken{AccessToken: signed, ExpiresIn: ttl}, true, nil
	}

	subjectClaims, kidKnown, err := t.keys.VerifyJWT(ctx, subjectToken)
	if errors.Is(err, ErrKeysUnread) {
		return IssuedToken{}, kidKnown, err
	}
	if err != nil {
		return IssuedToken{}, kidKnown, idpcrypto.InvalidGrant("invalid subject_token")
	}
	if _, hasAct := subjectClaims["act"]; hasAct {
		return IssuedToken{}, true, idpcrypto.InvalidGrant("already exchanged token cannot be exchanged again")
	}
	sub, _ := subjectClaims["sub"].(string)
	if strings.TrimSpace(sub) == "" {
		return IssuedToken{}, true, idpcrypto.InvalidGrant("subject_token missing sub")
	}
	if expVal, err := subjectClaims.GetExpirationTime(); err == nil && expVal != nil {
		rem := expVal.Unix() - now.Unix()
		if rem <= 0 {
			return IssuedToken{}, true, idpcrypto.InvalidGrant("subject_token expired")
		}
		if rem < ttl {
			ttl = rem
		}
	}
	out := jwt.MapClaims{
		"iss": t.cfg.Issuer,
		"aud": []string{idpcrypto.PlatformAudience},
		"iat": now.Unix(),
		"exp": now.Unix() + ttl,
		"jti": ids.New().String(),
		"act": map[string]string{"sub": actor.ClientID},
	}
	for _, name := range idpcrypto.ExchangedClaimNames {
		if v, ok := subjectClaims[name]; ok && v != nil {
			out[name] = v
		}
	}
	// To commission admin agents is the client's own right: nobody acts for it there (qits-5597).
	if groups, ok := out["groups"].([]any); ok {
		out["groups"] = slices.DeleteFunc(groups, func(g any) bool { return g == idpcrypto.RoleAdminAgentCommissioner })
	}
	signed, err := t.sign(out)
	if err != nil {
		return IssuedToken{}, true, err
	}
	return IssuedToken{AccessToken: signed, ExpiresIn: ttl}, true, nil
}

// ForPublicClient mints a workstation or CLI/SPA/DEV_SPA access token for a person.
func (t *TokenService) ForPublicClient(pc config.PublicClient, userID uuid.UUID, roles []string) (IssuedToken, error) {
	return t.forPublicClient(pc, userID, roles, nil)
}

// forPublicClient names the phone in a token of the qits app; peerID is nil for every other client.
func (t *TokenService) forPublicClient(pc config.PublicClient, userID uuid.UUID, roles []string, peerID *uuid.UUID) (IssuedToken, error) {
	now := time.Now().UTC()
	ttl := int64(pc.AccessTokenTTL.Seconds())
	claims := jwt.MapClaims{
		"iss": t.cfg.Issuer,
		"sub": userID.String(),
		"aud": []string{idpcrypto.PlatformAudience},
		"iat": now.Unix(),
		"exp": now.Unix() + ttl,
		"jti": ids.New().String(),
	}
	if pc.Kind == config.PublicClientWorkstation {
		claims["groups"] = []string{idpcrypto.RoleGitExternal}
		claims["credential_type"] = "workstation"
		claims["git_ref_pattern"] = idpcrypto.PersonGitRefPattern
		claims["git_refs"] = []string{idpcrypto.PersonGitRefPattern}
	} else {
		filtered := make([]string, 0, len(roles))
		for _, r := range roles {
			if !strings.HasPrefix(r, idpcrypto.SelfRolePrefix) {
				filtered = append(filtered, r)
			}
		}
		sort.Strings(filtered)
		claims["groups"] = filtered
		claims["credential_type"] = "cli"
		claims["git_refs"] = []string{idpcrypto.PersonGitRefPattern}
	}
	if peerID != nil {
		claims[idpcrypto.PeerIDClaim] = peerID.String()
	}
	signed, err := t.sign(claims)
	if err != nil {
		return IssuedToken{}, err
	}
	return IssuedToken{AccessToken: signed, ExpiresIn: ttl}, nil
}

// SelfTokenSource is an in-process TokenSource for telemetry, tlscert, and eventstream.
// It avoids loopback HTTP calls and satisfies contracts.Guard cleanly without self-pacts.
type SelfTokenSource struct {
	tokens   *TokenService
	clientID string

	mu     sync.Mutex
	cached string
	expiry time.Time
}

func NewSelfTokenSource(tokens *TokenService, clientID string) *SelfTokenSource {
	return &SelfTokenSource{tokens: tokens, clientID: clientID}
}

func (s *SelfTokenSource) Token(ctx context.Context) (string, error) {
	if s.clientID == "" {
		return "", errors.New("self idp client id not configured")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cached != "" && time.Now().Add(30*time.Second).Before(s.expiry) {
		return s.cached, nil
	}
	issued, err := s.tokens.ForClient(ctx, Client{
		ClientID:     s.clientID,
		Commissioned: false,
		Roles:        []string{idpcrypto.RoleSystem},
		Claims:       map[string]string{"project": "*"},
	})
	if err != nil {
		return "", err
	}
	s.cached = issued.AccessToken
	s.expiry = time.Now().Add(time.Duration(issued.ExpiresIn) * time.Second)
	return s.cached, nil
}

func (s *SelfTokenSource) Invalidate() {
	s.mu.Lock()
	s.cached = ""
	s.expiry = time.Time{}
	s.mu.Unlock()
}

func newUUID() uuid.UUID {
	return uuid.UUID(ids.New())
}

func toPGUUID(u uuid.UUID) pgtype.UUID {
	return pgtype.UUID{Bytes: u, Valid: true}
}

// toOptionalPGUUID is NULL for nil.
func toOptionalPGUUID(u *uuid.UUID) pgtype.UUID {
	if u == nil {
		return pgtype.UUID{}
	}
	return toPGUUID(*u)
}

func fromPGUUID(u pgtype.UUID) uuid.UUID {
	return uuid.UUID(u.Bytes)
}
