package domain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"qits.wohlben.eu/qits-idp-goservice/internal/config"
	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/store"
	"qits.wohlben.eu/qits-integrations-golib/db"
	"qits.wohlben.eu/qits-integrations-golib/publicgrant"
)

const (
	PreviousSecretGrace = 15 * time.Minute
	UnclaimedGCGrace    = 6 * time.Hour

	// statementPatience is how long a token waits for the database to say what it states of its client.
	// The pool alone would hold it for 15 s when the database is away.
	statementPatience = 2 * time.Second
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
	// PublicEndpoints is what the client's token states (publicgrant.Claim), as JSON; nil for nothing.
	PublicEndpoints json.RawMessage
	// ServiceProject is the slug of the project the client's service belongs to; "" when it is not known.
	ServiceProject string
	// CommissionsAdminAgents: the client's token has the role RoleAdminAgentCommissioner.
	CommissionsAdminAgents bool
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

// Start runs one-time seed, one-time env adoption, says who commissions admin agents, and loads the cache.
func (s *ServiceClients) Start(ctx context.Context) error {
	if err := s.seedOnce(ctx); err != nil {
		return fmt.Errorf("seed service client: %w", err)
	}
	if err := s.adoptOnce(ctx); err != nil {
		return fmt.Errorf("adopt env service clients: %w", err)
	}
	if err := s.setAdminAgentCommissioner(ctx); err != nil {
		return fmt.Errorf("set who commissions admin agents: %w", err)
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

// setAdminAgentCommissioner gives qits-workspaces' client the right to commission admin agents, and takes
// it from every other one (qits-5597). It runs at each start: the client may be older than the field, or
// a release that does not know the field created it.
func (s *ServiceClients) setAdminAgentCommissioner(ctx context.Context) error {
	changed, err := store.New(s.pool).SetAdminAgentCommissioner(ctx, s.cfg.AgentCommissionerClientID())
	if err != nil || s.log == nil {
		return err
	}
	for _, c := range changed {
		s.log.InfoContext(ctx, "whether a service client commissions admin agents changed",
			"clientId", c.ClientID, "commissionsAdminAgents", c.CommissionsAdminAgents)
	}
	return nil
}

// LogAdminAgentsOfOthers logs, by owner, how many live credentials of admin agents service clients other than
// qits-workspaces have: they could commission them before qits-5597. It counts only, and decides nothing.
func (s *ServiceClients) LogAdminAgentsOfOthers(ctx context.Context, log *slog.Logger) {
	ctx, cancel := context.WithTimeout(ctx, statementPatience)
	defer cancel()
	owners, err := store.New(s.pool).CountAdminAgentsOfOthers(ctx, store.CountAdminAgentsOfOthersParams{
		Now:          pgtype.Timestamptz{Time: s.now(), Valid: true},
		Commissioner: s.cfg.AgentCommissionerClientID(),
	})
	if err != nil {
		log.WarnContext(ctx, "the admin agents that qits-workspaces did not commission could not be counted", "error", err)
		return
	}
	for _, o := range owners {
		log.WarnContext(ctx, "a service client other than qits-workspaces has live credentials of admin agents",
			"owner", o.Owner, "tokens", o.Tokens, "clients", o.Clients)
	}
	if len(owners) == 0 {
		log.InfoContext(ctx, "no service client other than qits-workspaces has live credentials of admin agents")
	}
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

// storable reports whether id can be in a text column at all. Postgres answers the read of any other
// with an error, and that is no failure: nothing has that id.
func storable(id string) bool {
	return utf8.ValidString(id) && !strings.ContainsRune(id, 0)
}

// getRow answers the row of clientID and whether there is one. An error is neither: the read failed.
func (s *ServiceClients) getRow(ctx context.Context, clientID string) (store.IdpServiceClient, bool, error) {
	s.mu.RLock()
	row, ok := s.byID[clientID]
	s.mu.RUnlock()
	if ok {
		return row, true, nil
	}
	if !storable(clientID) {
		return store.IdpServiceClient{}, false, nil
	}
	// On miss, check Postgres directly so externally migrated or sibling-created rows work immediately.
	dbRow, err := store.New(s.pool).GetServiceClient(ctx, clientID)
	if errors.Is(err, pgx.ErrNoRows) {
		return store.IdpServiceClient{}, false, nil
	}
	if err != nil {
		return store.IdpServiceClient{}, false, fmt.Errorf("read the service client: %w", err)
	}
	s.mu.Lock()
	s.byID[clientID] = dbRow
	s.mu.Unlock()
	return dbRow, true, nil
}

// Exists reports whether clientID is a live service client. With an error it is not known.
func (s *ServiceClients) Exists(ctx context.Context, clientID string) (bool, error) {
	_, ok, err := s.getRow(ctx, clientID)
	return ok, err
}

// Authenticate checks clientID + secret against current and grace-window previous secret.
// Returns (client, known, ok, err): known is true if the client exists locally even when secret mismatched.
// With an error there is no verdict: the database could not be read. A cached row whose secret matches
// needs no database.
func (s *ServiceClients) Authenticate(ctx context.Context, clientID, secret string) (Client, bool, bool, error) {
	if clientID == "" || strings.HasPrefix(clientID, idpcrypto.DynamicClientPrefix) {
		return Client{}, false, false, nil
	}
	row, ok, err := s.getRow(ctx, clientID)
	if err != nil || !ok {
		return Client{}, false, false, err
	}
	match, source := s.matchRow(row, secret)
	if !match {
		// Re-fetch from DB in case secret was rotated by another replica or ad-hoc migration.
		fresh, err := store.New(s.pool).GetServiceClient(ctx, clientID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return Client{}, true, false, fmt.Errorf("read the service client again: %w", err)
		}
		if err == nil {
			s.mu.Lock()
			s.byID[clientID] = fresh
			s.mu.Unlock()
			row = fresh
			match, source = s.matchRow(row, secret)
		}
	}
	if !match {
		return Client{}, true, false, nil
	}
	roles := []string{idpcrypto.RoleSystem}
	if row.CommissionsAdminAgents {
		roles = append(roles, idpcrypto.RoleAdminAgentCommissioner)
	}
	s.logAuthOnce(clientID, source, roles)
	return Client{
		ClientID:     row.ClientID,
		Commissioned: false,
		Roles:        roles,
		Claims:       map[string]string{"project": "*"},
		CreatedAt:    row.CreatedAt.Time.UTC(),
	}, true, true, nil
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

func (s *ServiceClients) logAuthOnce(clientID, source string, roles []string) {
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
		s.log.Info("service client authenticated", "clientId", idpcrypto.LoggableClientID(clientID), "secret", source, "roles", roles)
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
		// No caller says it (qits-5597).
		CommissionsAdminAgents: clientID == s.cfg.AgentCommissionerClientID(),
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

// ReplacePublicEndpoints stores what the service of clientID may publish; a grant without paths clears
// it. g has to be valid. One that is there already is not written again.
func (s *ServiceClients) ReplacePublicEndpoints(ctx context.Context, clientID, callerID string, g publicgrant.Grant) (ServiceClientRecord, error) {
	var stated *string
	if !g.Empty() {
		raw, err := g.Encode()
		if err != nil {
			return ServiceClientRecord{}, err
		}
		text := string(raw)
		stated = &text
	}
	if !storable(clientID) {
		return ServiceClientRecord{}, idpcrypto.NotFound("no such service client")
	}
	row, err := store.New(s.pool).UpdateServiceClientPublicEndpoints(ctx, store.UpdateServiceClientPublicEndpointsParams{
		ClientID:        clientID,
		PublicEndpoints: stated,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return s.Get(ctx, clientID)
	}
	if err != nil {
		return ServiceClientRecord{}, err
	}
	s.mu.Lock()
	s.byID[row.ClientID] = row
	s.mu.Unlock()
	if s.log != nil {
		s.log.InfoContext(ctx, "the public endpoints of a service client changed",
			"clientId", row.ClientID, "caller", callerID, "host", g.Host, "issuer", g.Issuer, "paths", g.Normal().Paths)
	}
	return toServiceClientRecord(row), nil
}

// ReplaceProject stores the project, by its slug, that the service of clientID belongs to. The same one
// is not written again.
func (s *ServiceClients) ReplaceProject(ctx context.Context, clientID, callerID, project string) (ServiceClientRecord, error) {
	if err := idpcrypto.ValidateProjectSlug(project); err != nil {
		return ServiceClientRecord{}, err
	}
	if !storable(clientID) {
		return ServiceClientRecord{}, idpcrypto.NotFound("no such service client")
	}
	row, err := store.New(s.pool).UpdateServiceClientProject(ctx, store.UpdateServiceClientProjectParams{
		ClientID: clientID, ServiceProject: project,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return s.Get(ctx, clientID)
	}
	if err != nil {
		return ServiceClientRecord{}, err
	}
	s.mu.Lock()
	s.byID[row.ClientID] = row
	s.mu.Unlock()
	if s.log != nil {
		s.log.InfoContext(ctx, "the project of a service client changed",
			"clientId", row.ClientID, "caller", callerID, "project", project)
	}
	return toServiceClientRecord(row), nil
}

// Stated is what a new token of clientID states: what it may publish, nil for nothing, and the project
// of its service, "" when that is not known. It reads the database, as another task may have changed the
// row, and takes the cached statement only when that fails.
func (s *ServiceClients) Stated(ctx context.Context, clientID string) (*publicgrant.Grant, string) {
	if !storable(clientID) {
		return nil, ""
	}
	readCtx, cancel := context.WithTimeout(ctx, statementPatience)
	defer cancel()
	stated, err := store.New(s.pool).GetServiceClientStatement(readCtx, clientID)
	switch {
	case err == nil:
		s.mu.Lock()
		if row, ok := s.byID[clientID]; ok {
			row.PublicEndpoints, row.ServiceProject = stated.PublicEndpoints, stated.ServiceProject
			s.byID[clientID] = row
		}
		s.mu.Unlock()
	case errors.Is(err, pgx.ErrNoRows):
		return nil, ""
	default:
		s.mu.RLock()
		row := s.byID[clientID]
		stated = store.GetServiceClientStatementRow{PublicEndpoints: row.PublicEndpoints, ServiceProject: row.ServiceProject}
		s.mu.RUnlock()
		if s.log != nil && ctx.Err() == nil {
			s.log.WarnContext(ctx, "a token states what is cached of its client: the database could not be read",
				"clientId", idpcrypto.LoggableClientID(clientID), "error", err)
		}
	}
	grant, err := parsePublicEndpoints(stated.PublicEndpoints)
	if err != nil && s.log != nil {
		s.log.ErrorContext(ctx, "the stored public endpoints of a service client do not parse: its token states none",
			"clientId", idpcrypto.LoggableClientID(clientID), "error", err)
	}
	return grant, projectOf(stated.ServiceProject)
}

func projectOf(slug *string) string {
	if slug == nil {
		return ""
	}
	return *slug
}

// parsePublicEndpoints reads the column public_endpoints: nil for NULL and for a grant of nothing.
func parsePublicEndpoints(raw *string) (*publicgrant.Grant, error) {
	if raw == nil {
		return nil, nil
	}
	g, err := publicgrant.Parse([]byte(*raw))
	if err != nil || g.Empty() {
		return nil, err
	}
	return &g, nil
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
	var stated json.RawMessage
	// One that does not parse is stated nowhere; ServiceClients.Stated logs it.
	if g, err := parsePublicEndpoints(r.PublicEndpoints); err == nil && g != nil {
		stated = json.RawMessage(*r.PublicEndpoints)
	}
	return ServiceClientRecord{
		ClientID:        r.ClientID,
		Source:          "database",
		CreatedBy:       r.CreatedBy,
		CreatedAt:       r.CreatedAt.Time.UTC(),
		RotatedAt:       rot,
		PublicEndpoints: stated,
		ServiceProject:  projectOf(r.ServiceProject),

		CommissionsAdminAgents: r.CommissionsAdminAgents,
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

// getRow answers the row of clientID and whether there is one. An error is neither: the read failed.
func (d *DynamicClients) getRow(ctx context.Context, clientID string) (store.IdpClient, bool, error) {
	if !strings.HasPrefix(clientID, idpcrypto.DynamicClientPrefix) || !storable(clientID) {
		return store.IdpClient{}, false, nil
	}
	d.mu.RLock()
	row, ok := d.cache[clientID]
	d.mu.RUnlock()
	if ok {
		return row, true, nil
	}
	row, err := store.New(d.pool).GetCommissionedClient(ctx, clientID)
	if errors.Is(err, pgx.ErrNoRows) {
		return store.IdpClient{}, false, nil
	}
	if err != nil {
		return store.IdpClient{}, false, fmt.Errorf("read the commissioned client: %w", err)
	}
	d.mu.Lock()
	d.cache[clientID] = row
	d.mu.Unlock()
	return row, true, nil
}

// Authenticate checks clientID + secret. Returns (client, known, ok, err); with an error there is no
// verdict: the database could not be read.
func (d *DynamicClients) Authenticate(ctx context.Context, clientID, secret string) (Client, bool, bool, error) {
	row, ok, err := d.getRow(ctx, clientID)
	if err != nil || !ok {
		return Client{}, false, false, err
	}
	if !idpcrypto.MatchSecret(row.SecretHash, secret) {
		return Client{}, true, false, nil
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
	}, true, true, nil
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

// ByID reads a commissioned client past the cache: another task may have decommissioned it.
func (d *DynamicClients) ByID(ctx context.Context, clientID string) (CommissionedClientRecord, bool, error) {
	row, err := store.New(d.pool).GetCommissionedClient(ctx, clientID)
	if errors.Is(err, pgx.ErrNoRows) {
		return CommissionedClientRecord{}, false, nil
	}
	if err != nil {
		return CommissionedClientRecord{}, false, fmt.Errorf("read the commissioned client: %w", err)
	}
	return toCommissionedClientRecord(row), true, nil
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
	row, ok, err := d.getRow(ctx, clientID)
	if err != nil {
		return err
	}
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

// Authenticate returns (client, known, ok, err). With an error there is no verdict: the database could
// not be read, and the credential may well be right.
func (r *ClientRegistry) Authenticate(ctx context.Context, clientID, secret string) (Client, bool, bool, error) {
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
	ClientID  string
	CreatedAt time.Time
	CreatedBy string
	Reason    string
}

// GCOutcome is the result of UnclaimedServiceClientCollector.Collect.
type GCOutcome struct {
	DryRun     bool
	Removed    []GCVerdict
	Kept       []GCVerdict
	KeptCounts map[string]int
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

func isForeignKeyViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}
