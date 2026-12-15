package domain

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"qits.wohlben.eu/qits-idp-goservice/internal/config"
	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/store"
	"qits.wohlben.eu/qits-integrations-golib/db"
)

const (
	PreviousSecretGrace = 15 * time.Minute
	UnclaimedGCGrace    = 6 * time.Hour
)

// Client is the authenticated representation of either a service client or commissioned client.
type Client struct {
	ClientID     string
	Commissioned bool
	Owner        string
	ContextKind  string
	ContextID    string
	Roles        []string
	Claims       map[string]string
	GitRefs      []string // nil = omitted, []string{} = empty list
	CreatedAt    time.Time
}

// HasRole reports whether this client carries role.
func (c Client) HasRole(role string) bool {
	for _, r := range c.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// ServiceClientRecord is the public view of a database service client (no secret hashes).
type ServiceClientRecord struct {
	ClientID  string
	Source    string
	CreatedBy string
	CreatedAt time.Time
	RotatedAt *time.Time
}

// CreatedServiceClient holds the one-time secret returned on create.
type CreatedServiceClient struct {
	ClientID  string
	Secret    string
	CreatedBy string
	CreatedAt time.Time
}

// RotatedServiceClient holds the one-time secret returned on rotate.
type RotatedServiceClient struct {
	ClientID  string
	Secret    string
	RotatedAt time.Time
}

// ServiceClients manages idp_service_client rows with an in-memory map
// plus DB-miss reload for live migration compatibility.
type ServiceClients struct {
	pool *db.Pool
	cfg  config.Config
	log  *slog.Logger

	mu      sync.RWMutex
	byID    map[string]store.IdpServiceClient
	logged  map[string]bool
	nowFunc func() time.Time
}

func NewServiceClients(pool *db.Pool, cfg config.Config, log *slog.Logger) *ServiceClients {
	return &ServiceClients{
		pool:    pool,
		cfg:     cfg,
		log:     log,
		byID:    make(map[string]store.IdpServiceClient),
		logged:  make(map[string]bool),
		nowFunc: time.Now,
	}
}

func (s *ServiceClients) now() time.Time {
	return s.nowFunc().UTC().Truncate(time.Microsecond)
}

// Start runs one-time seed, one-time env adoption, and loads the cache.
func (s *ServiceClients) Start(ctx context.Context) error {
	if err := s.seedOnce(ctx); err != nil {
		return fmt.Errorf("seed service client: %w", err)
	}
	if err := s.adoptOnce(ctx); err != nil {
		return fmt.Errorf("adopt env service clients: %w", err)
	}
	return s.Reload(ctx)
}

func (s *ServiceClients) seedOnce(ctx context.Context) error {
	if s.cfg.SeedClientID == "" || s.cfg.SeedClientSecret == "" {
		return nil
	}
	q := store.New(s.pool)
	has, err := q.HasSeedMarker(ctx)
	if err != nil {
		return err
	}
	if has {
		return nil
	}
	if err := s.validateID(s.cfg.SeedClientID); err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	tq := q.WithTx(tx)
	has, err = tq.HasSeedMarker(ctx)
	if err != nil {
		return err
	}
	if has {
		return nil
	}
	now := s.now()
	if err := tq.InsertServiceClientDoNothing(ctx, store.InsertServiceClientDoNothingParams{
		ClientID:   s.cfg.SeedClientID,
		SecretHash: idpcrypto.HashSecret(s.cfg.SeedClientSecret),
		CreatedBy:  "bootstrap",
		CreatedAt:  pgtype.Timestamptz{Time: now, Valid: true},
	}); err != nil {
		return err
	}
	if err := tq.InsertSeedMarker(ctx, store.InsertSeedMarkerParams{
		ClientID: s.cfg.SeedClientID,
		SeededAt: pgtype.Timestamptz{Time: now, Valid: true},
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *ServiceClients) adoptOnce(ctx context.Context) error {
	if len(s.cfg.AdoptClientIDs) == 0 {
		return nil
	}
	q := store.New(s.pool)
	has, err := q.HasAdoptionMarker(ctx)
	if err != nil {
		return err
	}
	if has {
		return nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	tq := q.WithTx(tx)
	has, err = tq.HasAdoptionMarker(ctx)
	if err != nil {
		return err
	}
	if has {
		return nil
	}
	now := s.now()
	for _, id := range s.cfg.AdoptClientIDs {
		sec := s.cfg.AdoptSecrets[id]
		if sec == "" || s.validateID(id) != nil {
			continue
		}
		if err := tq.InsertServiceClientDoNothing(ctx, store.InsertServiceClientDoNothingParams{
			ClientID:   id,
			SecretHash: idpcrypto.HashSecret(sec),
			CreatedBy:  "adopted",
			CreatedAt:  pgtype.Timestamptz{Time: now, Valid: true},
		}); err != nil {
			return err
		}
	}
	if err := tq.InsertAdoptionMarker(ctx, pgtype.Timestamptz{Time: now, Valid: true}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Reload loads all service clients from Postgres into the in-memory map.
func (s *ServiceClients) Reload(ctx context.Context) error {
	rows, err := store.New(s.pool).ListServiceClients(ctx)
	if err != nil {
		return err
	}
	m := make(map[string]store.IdpServiceClient, len(rows))
	for _, r := range rows {
		m[r.ClientID] = r
	}
	s.mu.Lock()
	s.byID = m
	s.mu.Unlock()
	return nil
}

func (s *ServiceClients) validateID(id string) error {
	if !idpcrypto.ValidServiceClientID(id) || s.cfg.IsPublicClient(id) {
		return idpcrypto.InvalidRequest("invalid service client id")
	}
	return nil
}

func (s *ServiceClients) getRow(ctx context.Context, clientID string) (store.IdpServiceClient, bool) {
	s.mu.RLock()
	row, ok := s.byID[clientID]
	s.mu.RUnlock()
	if ok {
		return row, true
	}
	// On miss, check Postgres directly so externally migrated or sibling-created rows work immediately.
	dbRow, err := store.New(s.pool).GetServiceClient(ctx, clientID)
	if err != nil {
		return store.IdpServiceClient{}, false
	}
	s.mu.Lock()
	s.byID[clientID] = dbRow
	s.mu.Unlock()
	return dbRow, true
}

// Exists reports whether clientID is a live service client.
func (s *ServiceClients) Exists(ctx context.Context, clientID string) bool {
	_, ok := s.getRow(ctx, clientID)
	return ok
}

// Authenticate checks clientID + secret against current and grace-window previous secret.
// Returns (client, known, ok): known is true if the client exists locally even when secret mismatched.
func (s *ServiceClients) Authenticate(ctx context.Context, clientID, secret string) (Client, bool, bool) {
	if clientID == "" || strings.HasPrefix(clientID, idpcrypto.DynamicClientPrefix) {
		return Client{}, false, false
	}
	row, ok := s.getRow(ctx, clientID)
	if !ok {
		return Client{}, false, false
	}
	match, source := s.matchRow(row, secret)
	if !match {
		// Re-fetch from DB in case secret was rotated by another replica or ad-hoc migration.
		if fresh, err := store.New(s.pool).GetServiceClient(ctx, clientID); err == nil {
			s.mu.Lock()
			s.byID[clientID] = fresh
			s.mu.Unlock()
			row = fresh
			match, source = s.matchRow(row, secret)
		}
	}
	if !match {
		return Client{}, true, false
	}
	s.logAuthOnce(clientID, source)
	return Client{
		ClientID:     row.ClientID,
		Commissioned: false,
		Roles:        []string{idpcrypto.RoleSystem},
		Claims:       map[string]string{"project": "*"},
		CreatedAt:    row.CreatedAt.Time.UTC(),
	}, true, true
}

func (s *ServiceClients) matchRow(row store.IdpServiceClient, secret string) (bool, string) {
	if idpcrypto.MatchSecret(row.SecretHash, secret) {
		return true, "current"
	}
	if row.PreviousSecretHash != nil && *row.PreviousSecretHash != "" &&
		row.PreviousValidUntil.Valid && row.PreviousValidUntil.Time.After(s.now()) {
		if idpcrypto.MatchSecret(*row.PreviousSecretHash, secret) {
			return true, "previous"
		}
	}
	return false, ""
}

func (s *ServiceClients) logAuthOnce(clientID, source string) {
	if s.log == nil {
		return
	}
	key := clientID + "\x00" + source
	s.mu.Lock()
	already := s.logged[key]
	if !already {
		s.logged[key] = true
	}
	s.mu.Unlock()
	if !already {
		s.log.Info("service client authenticated", "clientId", idpcrypto.LoggableClientID(clientID), "secret", source)
	}
}

func (s *ServiceClients) Create(ctx context.Context, clientID, createdBy string) (CreatedServiceClient, error) {
	clientID = strings.TrimSpace(clientID)
	if err := s.validateID(clientID); err != nil {
		return CreatedServiceClient{}, err
	}
	secret, err := idpcrypto.RandomCredential()
	if err != nil {
		return CreatedServiceClient{}, err
	}
	now := s.now()
	row, err := store.New(s.pool).InsertServiceClient(ctx, store.InsertServiceClientParams{
		ClientID:   clientID,
		SecretHash: idpcrypto.HashSecret(secret),
		CreatedBy:  createdBy,
		CreatedAt:  pgtype.Timestamptz{Time: now, Valid: true},
	})
	if err != nil {
		if isUniqueViolation(err) {
			return CreatedServiceClient{}, idpcrypto.Conflict("service client already exists")
		}
		return CreatedServiceClient{}, err
	}
	s.mu.Lock()
	s.byID[row.ClientID] = row
	s.mu.Unlock()
	return CreatedServiceClient{
		ClientID:  row.ClientID,
		Secret:    secret,
		CreatedBy: row.CreatedBy,
		CreatedAt: row.CreatedAt.Time.UTC(),
	}, nil
}

func (s *ServiceClients) Rotate(ctx context.Context, clientID string) (RotatedServiceClient, error) {
	secret, err := idpcrypto.RandomCredential()
	if err != nil {
		return RotatedServiceClient{}, err
	}
	now := s.now()
	row, err := store.New(s.pool).RotateServiceClientSecret(ctx, store.RotateServiceClientSecretParams{
		ClientID:           clientID,
		PreviousValidUntil: pgtype.Timestamptz{Time: now.Add(PreviousSecretGrace), Valid: true},
		SecretHash:         idpcrypto.HashSecret(secret),
		RotatedAt:          pgtype.Timestamptz{Time: now, Valid: true},
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return RotatedServiceClient{}, idpcrypto.NotFound("no such service client")
		}
		return RotatedServiceClient{}, err
	}
	s.mu.Lock()
	s.byID[row.ClientID] = row
	s.mu.Unlock()
	return RotatedServiceClient{
		ClientID:  row.ClientID,
		Secret:    secret,
		RotatedAt: row.RotatedAt.Time.UTC(),
	}, nil
}

func (s *ServiceClients) List(ctx context.Context) ([]ServiceClientRecord, error) {
	rows, err := store.New(s.pool).ListServiceClients(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ServiceClientRecord, 0, len(rows))
	m := make(map[string]store.IdpServiceClient, len(rows))
	for _, r := range rows {
		m[r.ClientID] = r
		out = append(out, toServiceClientRecord(r))
	}
	s.mu.Lock()
	s.byID = m
	s.mu.Unlock()
	return out, nil
}

func (s *ServiceClients) Get(ctx context.Context, clientID string) (ServiceClientRecord, error) {
	row, err := store.New(s.pool).GetServiceClient(ctx, clientID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ServiceClientRecord{}, idpcrypto.NotFound("no such service client")
		}
		return ServiceClientRecord{}, err
	}
	s.mu.Lock()
	s.byID[row.ClientID] = row
	s.mu.Unlock()
	return toServiceClientRecord(row), nil
}

func (s *ServiceClients) Delete(ctx context.Context, clientID, callerID string) error {
	if callerID != "" && clientID == callerID {
		return idpcrypto.Conflict("a service client cannot delete itself")
	}
	n, err := store.New(s.pool).DeleteServiceClient(ctx, clientID)
	if err != nil {
		return err
	}
	s.mu.Lock()
	delete(s.byID, clientID)
	s.mu.Unlock()
	if n == 0 {
		return idpcrypto.NotFound("no such service client")
	}
	return nil
}

func toServiceClientRecord(r store.IdpServiceClient) ServiceClientRecord {
	var rot *time.Time
	if r.RotatedAt.Valid {
		t := r.RotatedAt.Time.UTC()
		rot = &t
	}
	return ServiceClientRecord{
		ClientID:  r.ClientID,
		Source:    "database",
		CreatedBy: r.CreatedBy,
		CreatedAt: r.CreatedAt.Time.UTC(),
		RotatedAt: rot,
	}
}

// CommissionedClientRecord is the metadata of a commissioned dyn-* client.
type CommissionedClientRecord struct {
	ClientID    string
	Secret      string // only populated on Commission
	Owner       string
	ContextKind string
	ContextID   string
	Claims      map[string]string
	GitRefs     []string // nil = omitted
	CreatedAt   time.Time
}

// DynamicClients manages idp_client rows with a positive-only cache.
type DynamicClients struct {
	pool *db.Pool

	mu    sync.RWMutex
	cache map[string]store.IdpClient
}

func NewDynamicClients(pool *db.Pool) *DynamicClients {
	return &DynamicClients{
		pool:  pool,
		cache: make(map[string]store.IdpClient),
	}
}

// ClearCache drops all cached dynamic clients (useful in tests/reloads).
func (d *DynamicClients) ClearCache() {
	d.mu.Lock()
	d.cache = make(map[string]store.IdpClient)
	d.mu.Unlock()
}

func (d *DynamicClients) getRow(ctx context.Context, clientID string) (store.IdpClient, bool) {
	if !strings.HasPrefix(clientID, idpcrypto.DynamicClientPrefix) {
		return store.IdpClient{}, false
	}
	d.mu.RLock()
	row, ok := d.cache[clientID]
	d.mu.RUnlock()
	if ok {
		return row, true
	}
	row, err := store.New(d.pool).GetCommissionedClient(ctx, clientID)
	if err != nil {
		return store.IdpClient{}, false
	}
	d.mu.Lock()
	d.cache[clientID] = row
	d.mu.Unlock()
	return row, true
}

func (d *DynamicClients) Authenticate(ctx context.Context, clientID, secret string) (Client, bool, bool) {
	if !strings.HasPrefix(clientID, idpcrypto.DynamicClientPrefix) {
		return Client{}, false, false
	}
	row, ok := d.getRow(ctx, clientID)
	if !ok {
		return Client{}, false, false
	}
	if !idpcrypto.MatchSecret(row.SecretHash, secret) {
		return Client{}, true, false
	}
	return Client{
		ClientID:     row.ClientID,
		Commissioned: true,
		Owner:        row.Owner,
		ContextKind:  row.ContextKind,
		ContextID:    row.ContextID,
		Roles:        idpcrypto.CommissionRoles(row.ContextKind),
		Claims:       idpcrypto.ParseClaims(row.Claims),
		GitRefs:      idpcrypto.ParseGitRefs(row.GitRefs),
		CreatedAt:    row.CreatedAt.Time.UTC(),
	}, true, true
}

func (d *DynamicClients) Commission(
	ctx context.Context,
	owner, contextKind, contextID string,
	claims map[string]string,
	gitRefs []string,
) (CommissionedClientRecord, error) {
	contextKind = strings.TrimSpace(contextKind)
	contextID = strings.TrimSpace(contextID)
	if !idpcrypto.ValidContextKind(contextKind) {
		return CommissionedClientRecord{}, idpcrypto.InvalidRequest("invalid contextKind")
	}
	if contextKind == idpcrypto.ContextKindRepoRead {
		// A client never ends; a repo-read credential must (qits-3509).
		return CommissionedClientRecord{}, idpcrypto.InvalidRequest("repo-read is commissioned as a token, never as a client")
	}
	if contextID == "" || len(contextID) > idpcrypto.MaxContextIDLength {
		return CommissionedClientRecord{}, idpcrypto.InvalidRequest("invalid contextId")
	}
	validClaims, err := idpcrypto.ValidateClaims(claims)
	if err != nil {
		return CommissionedClientRecord{}, err
	}
	validRefs, err := idpcrypto.ValidateGitRefs(gitRefs)
	if err != nil {
		return CommissionedClientRecord{}, err
	}
	tail, err := idpcrypto.RandomBytes(16)
	if err != nil {
		return CommissionedClientRecord{}, err
	}
	secret, err := idpcrypto.RandomCredential()
	if err != nil {
		return CommissionedClientRecord{}, err
	}
	clientID := fmt.Sprintf("%s%s-%s-%s", idpcrypto.DynamicClientPrefix, contextKind, idpcrypto.Slug(contextID), tail)
	now := time.Now().UTC().Truncate(time.Microsecond)
	row, err := store.New(d.pool).InsertCommissionedClient(ctx, store.InsertCommissionedClientParams{
		ClientID:    clientID,
		SecretHash:  idpcrypto.HashSecret(secret),
		Owner:       owner,
		ContextKind: contextKind,
		ContextID:   contextID,
		Claims:      idpcrypto.FormatClaims(validClaims),
		GitRefs:     idpcrypto.FormatGitRefs(validRefs),
		CreatedAt:   pgtype.Timestamptz{Time: now, Valid: true},
	})
	if err != nil {
		return CommissionedClientRecord{}, err
	}
	d.mu.Lock()
	d.cache[row.ClientID] = row
	d.mu.Unlock()
	rec := toCommissionedClientRecord(row)
	rec.Secret = secret
	return rec, nil
}

func (d *DynamicClients) ListByOwner(ctx context.Context, owner string) ([]CommissionedClientRecord, error) {
	rows, err := store.New(d.pool).ListCommissionedClientsByOwner(ctx, owner)
	if err != nil {
		return nil, err
	}
	out := make([]CommissionedClientRecord, 0, len(rows))
	for _, r := range rows {
		out = append(out, toCommissionedClientRecord(r))
	}
	return out, nil
}

func (d *DynamicClients) ReplaceGitRefs(ctx context.Context, owner, clientID string, gitRefs []string) (CommissionedClientRecord, error) {
	if gitRefs == nil {
		return CommissionedClientRecord{}, idpcrypto.InvalidRequest("gitRefs is required")
	}
	validRefs, err := idpcrypto.ValidateGitRefs(gitRefs)
	if err != nil {
		return CommissionedClientRecord{}, err
	}
	d.evict(clientID)
	row, err := store.New(d.pool).UpdateCommissionedClientGitRefs(ctx, store.UpdateCommissionedClientGitRefsParams{
		ClientID: clientID,
		Owner:    owner,
		GitRefs:  idpcrypto.FormatGitRefs(validRefs),
	})
	d.evict(clientID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CommissionedClientRecord{}, idpcrypto.NotFound("no such commissioned client")
		}
		return CommissionedClientRecord{}, err
	}
	return toCommissionedClientRecord(row), nil
}

func (d *DynamicClients) Decommission(ctx context.Context, caller, clientID string) error {
	row, ok := d.getRow(ctx, clientID)
	if !ok {
		return idpcrypto.NotFound("no such commissioned client")
	}
	if row.Owner != caller && row.ClientID != caller {
		return idpcrypto.NotFound("no such commissioned client")
	}
	d.evict(clientID)
	n, err := store.New(d.pool).DeleteCommissionedClient(ctx, clientID)
	d.evict(clientID)
	if err != nil {
		return err
	}
	if n == 0 {
		return idpcrypto.NotFound("no such commissioned client")
	}
	return nil
}

func (d *DynamicClients) evict(clientID string) {
	d.mu.Lock()
	delete(d.cache, clientID)
	d.mu.Unlock()
}

func toCommissionedClientRecord(r store.IdpClient) CommissionedClientRecord {
	return CommissionedClientRecord{
		ClientID:    r.ClientID,
		Owner:       r.Owner,
		ContextKind: r.ContextKind,
		ContextID:   r.ContextID,
		Claims:      idpcrypto.ParseClaims(r.Claims),
		GitRefs:     idpcrypto.ParseGitRefs(r.GitRefs),
		CreatedAt:   r.CreatedAt.Time.UTC(),
	}
}

// ClientRegistry authenticates against ServiceClients then DynamicClients.
type ClientRegistry struct {
	Service *ServiceClients
	Dynamic *DynamicClients
}

// Authenticate returns (client, known, ok).
func (r *ClientRegistry) Authenticate(ctx context.Context, clientID, secret string) (Client, bool, bool) {
	if strings.HasPrefix(clientID, idpcrypto.DynamicClientPrefix) {
		return r.Dynamic.Authenticate(ctx, clientID, secret)
	}
	return r.Service.Authenticate(ctx, clientID, secret)
}

// GCClaim is one claimed service client submitted to POST /idp/api/gc/service-clients.
type GCClaim struct {
	ClientID string
}

// GCVerdict is one row in the GC outcome report.
type GCVerdict struct {
	ClientID  string    `json:"clientId"`
	CreatedAt time.Time `json:"createdAt"`
	CreatedBy string    `json:"createdBy"`
	Reason    string    `json:"reason"`
}

// GCOutcome is the result of UnclaimedServiceClientCollector.Collect.
type GCOutcome struct {
	DryRun     bool           `json:"dryRun"`
	Removed    []GCVerdict    `json:"removed"`
	Kept       []GCVerdict    `json:"kept"`
	KeptCounts map[string]int `json:"keptCounts"`
}

// CollectUnclaimedServiceClients implements UnclaimedServiceClientCollector.
func CollectUnclaimedServiceClients(
	ctx context.Context,
	svc *ServiceClients,
	dryRun bool,
	claimedIDs map[string]bool,
	callerID string,
) (GCOutcome, error) {
	if len(claimedIDs) == 0 {
		return GCOutcome{}, idpcrypto.InvalidRequest("claims must not be empty")
	}
	all, err := svc.List(ctx)
	if err != nil {
		return GCOutcome{}, err
	}
	sort.Slice(all, func(i, j int) bool { return all[i].ClientID < all[j].ClientID })
	cutoff := svc.now().Add(-UnclaimedGCGrace)

	out := GCOutcome{
		DryRun:  dryRun,
		Removed: []GCVerdict{},
		Kept:    []GCVerdict{},
		KeptCounts: map[string]int{
			"claimed": 0,
			"grace":   0,
			"caller":  0,
		},
	}

	for _, c := range all {
		var reason string
		switch {
		case claimedIDs[c.ClientID]:
			reason = "claimed"
		case !c.CreatedAt.IsZero() && c.CreatedAt.After(cutoff):
			reason = "grace"
		case c.ClientID == callerID:
			reason = "caller"
		default:
			reason = "unclaimed"
		}
		v := GCVerdict{
			ClientID:  c.ClientID,
			CreatedAt: c.CreatedAt,
			CreatedBy: c.CreatedBy,
			Reason:    reason,
		}
		if reason == "unclaimed" {
			if !dryRun {
				if err := svc.Delete(ctx, c.ClientID, callerID); err != nil {
					var oerr *idpcrypto.OAuthError
					if !errors.As(err, &oerr) || oerr.Code != "not_found" {
						return GCOutcome{}, err
					}
				}
			}
			out.Removed = append(out.Removed, v)
		} else {
			out.Kept = append(out.Kept, v)
			out.KeptCounts[reason]++
		}
	}
	return out, nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
