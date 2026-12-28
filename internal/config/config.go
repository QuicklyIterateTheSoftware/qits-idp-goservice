package config

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// PublicClientKind distinguishes the five configured public OAuth clients.
type PublicClientKind string

const (
	PublicClientWorkstation PublicClientKind = "workstation"
	PublicClientCLI         PublicClientKind = "cli"
	PublicClientDevSPA      PublicClientKind = "dev_spa"
	PublicClientSPA         PublicClientKind = "spa"
	// PublicClientAndroid is the qits Android app (qits-4184): PKCE S256, the
	// one fixed loopback redirect AndroidRedirectURI, a required peer_id that
	// binds its refresh family to the phone's network-access peer, and the
	// remembered-device lifetime (DeviceIdleTTL / DeviceAbsoluteTTL).
	PublicClientAndroid PublicClientKind = "android"
)

// AndroidRedirectURI is the only redirect_uri the qits-android client may use.
// The app's WebView intercepts it; it is never actually loaded, so it carries
// no port.
const AndroidRedirectURI = "http://127.0.0.1/qits-android/callback"

// PublicClient describes one configured PKCE public client.
type PublicClient struct {
	ID             string
	Kind           PublicClientKind
	CodeTTL        time.Duration
	AccessTokenTTL time.Duration
}

// Config holds all runtime settings for qits-idp-goservice.
type Config struct {
	Environment  string
	Domain       string // normalized lowercase QITS_DOMAIN, or "localhost"
	Issuer       string // https://idp.qits.<domain>
	EndpointBase string // e.g. https://idp.qits.<domain>/idp (no trailing slash)

	SigningKeyBits           int
	TokenTTL                 time.Duration
	TokenIntrospectionJWTTTL time.Duration
	TokenMaxExpiresInSeconds int64
	TokenExchangeActors      map[string]bool
	TokenExchangeTTL         time.Duration
	RefreshTokenTTL          time.Duration
	SessionTTL               time.Duration
	DeviceIdleTTL            time.Duration
	DeviceAbsoluteTTL        time.Duration
	DeviceReuseGrace         time.Duration

	WorkstationClient PublicClient
	CLIClient         PublicClient
	DevSPAClient      PublicClient
	SPAClient         PublicClient
	AndroidClient     PublicClient

	WebAuthnRPName       string
	WebAuthnChallengeKey string
	ChallengeCookieName  string

	SeedClientID     string
	SeedClientSecret string
	AdoptClientIDs   []string
	AdoptSecrets     map[string]string

	SelfClientID     string
	SelfClientSecret string

	// OnboardingApplication names qits-onboarding's application (qits-4230,
	// QITS_IDP_ONBOARDING_APPLICATION, default qits-onboarding). Its own
	// service client, <environment>-<application>, may mint register tokens
	// and read them back by id; no other client gains anything from it.
	OnboardingApplication string

	// PublicEndpointRegistrars are the service clients that may write what a
	// service client publishes at the public ingress (qits-5263,
	// QITS_IDP_PUBLIC_ENDPOINT_REGISTRARS, default the deployer's client,
	// <environment>-qits-deployments-goservice). Any other could give itself
	// a public path.
	PublicEndpointRegistrars map[string]bool

	// ServiceProjectRegistrars are the service clients that may write which
	// project a service client belongs to (qits-5401,
	// QITS_IDP_SERVICE_PROJECT_REGISTRARS, default the deployer's client). Any
	// other could claim the project of another service.
	ServiceProjectRegistrars map[string]bool

	// ServiceClientManagers are the service clients that may create, rotate and
	// delete service clients (qits-5325, QITS_IDP_SERVICE_CLIENT_MANAGERS,
	// default the deployer's client and the bootstrap's, <environment>-qits-
	// deployments-goservice and <environment>-qits-bootstrap). Whoever may
	// rotate a client gets its new secret, and with it all its rights.
	ServiceClientManagers map[string]bool

	// RegisterTokenMinters are the service clients that may mint register tokens
	// and read one by id with Basic (qits-5478, QITS_IDP_REGISTER_TOKEN_MINTERS,
	// default the bootstrap's client, <environment>-qits-bootstrap). Whoever
	// mints one can register with it, and is then an admin. qits-onboarding is
	// not here: OnboardingApplication lets it in by its bearer.
	RegisterTokenMinters map[string]bool

	// ServiceClientCollectors are the service clients that may run the clean-up
	// of service clients (qits-5325, QITS_IDP_SERVICE_CLIENT_COLLECTORS, default
	// the orchestrator's client, <environment>-qits-orchestrator-goservice). It
	// deletes each client that the caller does not claim.
	ServiceClientCollectors map[string]bool

	// HTTP / TLS / Direct ingress
	PlainAddr       string
	TLSAddr         string
	TLSEnabled      bool
	CertFile        string
	KeyFile         string
	ServedHosts     []string
	ShutdownDelay   time.Duration
	DBRetryDeadline time.Duration

	// PublicOrigin is https://<host>[:<port>] of the project's public host, from
	// what the deployer hands a service with an endpoints.yml
	// (QITS_PUBLIC_ENDPOINT_HOST and _PORT); "" without one (qits-5479).
	PublicOrigin string
	// NetworkAccessURL is qits-network-access with its path (QITS_NETWORK_ACCESS_URL),
	// which connects the devices; "" without a domain.
	NetworkAccessURL string
	// NodesURL is the service of the nodes with its path (QITS_NODES_URL), https://nodes.<domain>/nodes by default.
	NodesURL string

	// Eventstream & Frontend
	EventstreamEnabled bool
	EventsURL          string
	WebUIDir           string
}

// Load reads Config from process environment variables with platform defaults.
func Load() (Config, error) {
	env := envOr("QITS_ENVIRONMENT", "dev")
	rawDomain := strings.TrimSpace(strings.ToLower(os.Getenv("QITS_DOMAIN")))
	domain := rawDomain
	if domain == "" {
		domain = "localhost"
	}

	issuer := "https://idp.qits." + domain
	endpointBase := strings.TrimRight(strings.TrimSpace(os.Getenv("QITS_IDP_ENDPOINT_BASE")), "/")
	if endpointBase == "" {
		if rawDomain == "" {
			endpointBase = fmt.Sprintf("http://%s-qits-idp:8080/idp", env)
		} else {
			endpointBase = fmt.Sprintf("https://idp.qits.%s/idp", domain)
		}
	}

	signingKeyBits := envInt("QITS_IDP_SIGNING_KEY_BITS", 2048)
	tokenTTL := time.Duration(envInt64("QITS_IDP_TOKEN_TTL_SECONDS", 3600)) * time.Second
	introspectTTL := time.Duration(envInt64("QITS_IDP_TOKEN_INTROSPECTION_JWT_TTL_SECONDS", 300)) * time.Second
	maxExpiresIn := envInt64("QITS_IDP_TOKEN_MAX_EXPIRES_IN_SECONDS", 86400)
	exchangeTTL := time.Duration(envInt64("QITS_IDP_TOKEN_EXCHANGE_TTL_SECONDS", 300)) * time.Second

	actors := envSet("QITS_IDP_TOKEN_EXCHANGE_ACTORS", fmt.Sprintf("%s-qits-egress-goservice,%s-qits-egress", env, env))

	wsCodeTTL, err := envDuration("QITS_IDP_WORKSTATION_AUTHORIZATION_CODE_TTL", 2*time.Minute)
	if err != nil {
		return Config{}, fmt.Errorf("QITS_IDP_WORKSTATION_AUTHORIZATION_CODE_TTL: %w", err)
	}
	cliCodeTTL, err := envDuration("QITS_IDP_CLI_AUTHORIZATION_CODE_TTL", 5*time.Minute)
	if err != nil {
		return Config{}, fmt.Errorf("QITS_IDP_CLI_AUTHORIZATION_CODE_TTL: %w", err)
	}
	devSPACodeTTL, err := envDuration("QITS_IDP_DEV_SPA_AUTHORIZATION_CODE_TTL", 2*time.Minute)
	if err != nil {
		return Config{}, fmt.Errorf("QITS_IDP_DEV_SPA_AUTHORIZATION_CODE_TTL: %w", err)
	}
	spaCodeTTL, err := envDuration("QITS_IDP_SPA_AUTHORIZATION_CODE_TTL", 2*time.Minute)
	if err != nil {
		return Config{}, fmt.Errorf("QITS_IDP_SPA_AUTHORIZATION_CODE_TTL: %w", err)
	}
	refreshTTL, err := envDuration("QITS_IDP_WORKSTATION_REFRESH_TOKEN_TTL", 720*time.Hour)
	if err != nil {
		return Config{}, fmt.Errorf("QITS_IDP_WORKSTATION_REFRESH_TOKEN_TTL: %w", err)
	}
	sessionTTL, err := envDuration("QITS_IDP_SESSION_TTL", 12*time.Hour)
	if err != nil {
		return Config{}, fmt.Errorf("QITS_IDP_SESSION_TTL: %w", err)
	}
	deviceIdleTTL, err := envDuration("QITS_IDP_DEVICE_IDLE_TTL", 720*time.Hour)
	if err != nil {
		return Config{}, fmt.Errorf("QITS_IDP_DEVICE_IDLE_TTL: %w", err)
	}
	deviceAbsTTL, err := envDuration("QITS_IDP_DEVICE_ABSOLUTE_TTL", 2160*time.Hour)
	if err != nil {
		return Config{}, fmt.Errorf("QITS_IDP_DEVICE_ABSOLUTE_TTL: %w", err)
	}
	deviceGrace, err := envDuration("QITS_IDP_DEVICE_REUSE_GRACE", 30*time.Second)
	if err != nil {
		return Config{}, fmt.Errorf("QITS_IDP_DEVICE_REUSE_GRACE: %w", err)
	}

	wsAccessTTL := time.Duration(envInt64("QITS_IDP_WORKSTATION_ACCESS_TOKEN_TTL_SECONDS", 900)) * time.Second
	cliAccessTTL := time.Duration(envInt64("QITS_IDP_CLI_ACCESS_TOKEN_TTL_SECONDS", 900)) * time.Second

	// Legacy env adoption list
	var adoptIDs []string
	adoptSecrets := make(map[string]string)
	for _, raw := range strings.Split(os.Getenv("QITS_IDP_CLIENTS"), ",") {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		adoptIDs = append(adoptIDs, id)
		envKey := "QITS_IDP_CLIENT_" + strings.ToUpper(strings.ReplaceAll(id, "-", "_")) + "_SECRET"
		if sec := os.Getenv(envKey); sec != "" {
			adoptSecrets[id] = sec
		}
	}

	certFile := strings.TrimSpace(os.Getenv("QITS_TLS_CERT_FILE"))
	keyFile := strings.TrimSpace(os.Getenv("QITS_TLS_KEY_FILE"))
	tlsEnabled := certFile != "" || keyFile != ""
	if v := strings.TrimSpace(os.Getenv("QITS_INGRESS_TLS_ENABLED")); v != "" {
		tlsEnabled = strings.EqualFold(v, "true") || v == "1"
	}

	var servedHosts []string
	for _, h := range strings.Split(os.Getenv("QITS_SERVED_HOSTS"), ",") {
		h = strings.TrimSpace(h)
		if h != "" {
			servedHosts = append(servedHosts, h)
		}
	}

	eventstreamEnabled := true
	if v := strings.TrimSpace(os.Getenv("QITS_EVENTSTREAM_ENABLED")); v != "" {
		eventstreamEnabled = strings.EqualFold(v, "true") || v == "1"
	}

	eventsURL := strings.TrimRight(strings.TrimSpace(os.Getenv("QITS_EVENTS_URL")), "/")
	if eventsURL == "" && rawDomain != "" {
		eventsURL = "https://events.qits." + domain
	}

	networkAccessURL := strings.TrimRight(strings.TrimSpace(os.Getenv("QITS_NETWORK_ACCESS_URL")), "/")
	if networkAccessURL == "" && rawDomain != "" {
		networkAccessURL = "https://network-access.qits." + domain + "/network-access"
	}

	nodesURL := strings.TrimRight(strings.TrimSpace(os.Getenv("QITS_NODES_URL")), "/")
	if nodesURL == "" && rawDomain != "" {
		nodesURL = "https://nodes." + domain + "/nodes"
	}

	challengeKey := os.Getenv("QITS_IDP_WEBAUTHN_CHALLENGE_KEY")
	if challengeKey == "" {
		challengeKey = os.Getenv("QUARKUS_HTTP_AUTH_SESSION_ENCRYPTION_KEY")
	}

	return Config{
		Environment:              env,
		Domain:                   domain,
		Issuer:                   issuer,
		EndpointBase:             endpointBase,
		SigningKeyBits:           signingKeyBits,
		TokenTTL:                 tokenTTL,
		TokenIntrospectionJWTTTL: introspectTTL,
		TokenMaxExpiresInSeconds: maxExpiresIn,
		TokenExchangeActors:      actors,
		TokenExchangeTTL:         exchangeTTL,
		RefreshTokenTTL:          refreshTTL,
		SessionTTL:               sessionTTL,
		DeviceIdleTTL:            deviceIdleTTL,
		DeviceAbsoluteTTL:        deviceAbsTTL,
		DeviceReuseGrace:         deviceGrace,
		WorkstationClient: PublicClient{
			ID:             envOr("QITS_IDP_WORKSTATION_CLIENT_ID", "qits-git-workstation"),
			Kind:           PublicClientWorkstation,
			CodeTTL:        wsCodeTTL,
			AccessTokenTTL: wsAccessTTL,
		},
		CLIClient: PublicClient{
			ID:             envOr("QITS_IDP_CLI_CLIENT_ID", "qits-cli"),
			Kind:           PublicClientCLI,
			CodeTTL:        cliCodeTTL,
			AccessTokenTTL: cliAccessTTL,
		},
		DevSPAClient: PublicClient{
			ID:             envOr("QITS_IDP_DEV_SPA_CLIENT_ID", "qits-landing-dev"),
			Kind:           PublicClientDevSPA,
			CodeTTL:        devSPACodeTTL,
			AccessTokenTTL: cliAccessTTL,
		},
		SPAClient: PublicClient{
			ID:             envOr("QITS_IDP_SPA_CLIENT_ID", "qits-spa"),
			Kind:           PublicClientSPA,
			CodeTTL:        spaCodeTTL,
			AccessTokenTTL: cliAccessTTL,
		},
		AndroidClient: PublicClient{
			ID:             envOr("QITS_IDP_ANDROID_CLIENT_ID", "qits-android"),
			Kind:           PublicClientAndroid,
			CodeTTL:        cliCodeTTL,
			AccessTokenTTL: cliAccessTTL,
		},
		WebAuthnRPName:           envOr("QITS_IDP_WEBAUTHN_RP_NAME", "qits platform"),
		WebAuthnChallengeKey:     challengeKey,
		ChallengeCookieName:      envOr("QITS_IDP_WEBAUTHN_CHALLENGE_COOKIE_NAME", "_quarkus_webauthn_challenge"),
		SeedClientID:             strings.TrimSpace(os.Getenv("QITS_IDP_SEED_CLIENT_ID")),
		SeedClientSecret:         os.Getenv("QITS_IDP_SEED_CLIENT_SECRET"),
		AdoptClientIDs:           adoptIDs,
		AdoptSecrets:             adoptSecrets,
		SelfClientID:             strings.TrimSpace(os.Getenv("QITS_RESOURCE_IDP_CLIENT_ID")),
		SelfClientSecret:         os.Getenv("QITS_RESOURCE_IDP_CLIENT_SECRET"),
		OnboardingApplication:    envOr("QITS_IDP_ONBOARDING_APPLICATION", "qits-onboarding"),
		PublicEndpointRegistrars: envSet("QITS_IDP_PUBLIC_ENDPOINT_REGISTRARS", env+"-qits-deployments-goservice"),
		ServiceProjectRegistrars: envSet("QITS_IDP_SERVICE_PROJECT_REGISTRARS", env+"-qits-deployments-goservice"),
		ServiceClientManagers:    envNames("QITS_IDP_SERVICE_CLIENT_MANAGERS", env+"-qits-deployments-goservice,"+env+"-qits-bootstrap"),
		RegisterTokenMinters:     envNames("QITS_IDP_REGISTER_TOKEN_MINTERS", env+"-qits-bootstrap"),
		ServiceClientCollectors:  envNames("QITS_IDP_SERVICE_CLIENT_COLLECTORS", env+"-qits-orchestrator-goservice"),
		PlainAddr:                envOr("QITS_HTTP_ADDR", ":8080"),
		TLSAddr:                  envOr("QITS_TLS_ADDR", ":443"),
		TLSEnabled:               tlsEnabled,
		CertFile:                 certFile,
		KeyFile:                  keyFile,
		ServedHosts:              servedHosts,
		ShutdownDelay:            5 * time.Second,
		DBRetryDeadline:          15 * time.Second,
		PublicOrigin:             publicOrigin(os.Getenv("QITS_PUBLIC_ENDPOINT_HOST"), os.Getenv("QITS_PUBLIC_ENDPOINT_PORT")),
		NetworkAccessURL:         networkAccessURL,
		NodesURL:                 nodesURL,
		EventstreamEnabled:       eventstreamEnabled,
		EventsURL:                eventsURL,
		WebUIDir:                 envOr("QITS_IDP_WEBUI_DIR", "/work/webui"),
	}, nil
}

// Local reports whether this installation runs against a single-label local domain (no dot).
func (c Config) Local() bool {
	return !strings.Contains(c.Domain, ".")
}

// CanonicalOrigin returns the browser origin of the login page (no trailing slash).
func (c Config) CanonicalOrigin() string {
	if c.Local() {
		return "http://localhost:8080"
	}
	return "https://idp.qits." + c.Domain
}

// CanonicalAuthority returns the host[:port] of CanonicalOrigin.
func (c Config) CanonicalAuthority() string {
	if c.Local() {
		return "localhost:8080"
	}
	return "idp.qits." + c.Domain
}

// AgentCommissionerClientID is the client id of qits-workspaces, which alone commissions admin agents.
// Its token alone has the role qits:admin-agent-commissioner (qits-5597), which the service sets by this name:
// whoever renames the application of qits-workspaces changes it here first.
// Before that every service client could commission a token of their kind, and an old one may still live, so
// whoever is asked what only an admin may do has to look at its owner (qits-5558). It is no setting: a
// deployment setting that named another service here would make that one an admin.
func (c Config) AgentCommissionerClientID() string {
	return c.Environment + "-qits-workspaces-goservice"
}

// OnboardingClientID is the client id of qits-onboarding's own service client:
// <environment>-<application>, the way every service client is named.
func (c Config) OnboardingClientID() string {
	return c.Environment + "-" + c.OnboardingApplication
}

// PublicClientByID looks up one of the five configured public clients.
func (c Config) PublicClientByID(id string) (PublicClient, bool) {
	switch id {
	case c.WorkstationClient.ID:
		return c.WorkstationClient, true
	case c.CLIClient.ID:
		return c.CLIClient, true
	case c.DevSPAClient.ID:
		return c.DevSPAClient, true
	case c.SPAClient.ID:
		return c.SPAClient, true
	case c.AndroidClient.ID:
		return c.AndroidClient, true
	default:
		return PublicClient{}, false
	}
}

// IsPublicClient reports whether id matches any configured public client.
func (c Config) IsPublicClient(id string) bool {
	_, ok := c.PublicClientByID(id)
	return ok
}

// publicOrigin leaves out the port of https, as links do.
func publicOrigin(host, port string) string {
	host, port = strings.TrimSpace(host), strings.TrimSpace(port)
	if host == "" {
		return ""
	}
	if port != "" && port != "443" {
		host = net.JoinHostPort(host, port)
	}
	return "https://" + host
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

// envSet is the comma list of key, or of fallback when key is blank.
func envSet(key, fallback string) map[string]bool {
	set := make(map[string]bool)
	for _, v := range strings.Split(envOr(key, fallback), ",") {
		if v = strings.TrimSpace(v); v != "" {
			set[v] = true
		}
	}
	return set
}

// envNames is envSet for a list that may not be empty: a value without a name
// counts as missing, so that a slip does not lock every caller out.
func envNames(key, fallback string) map[string]bool {
	if set := envSet(key, fallback); len(set) > 0 {
		return set
	}
	set := make(map[string]bool)
	for _, v := range strings.Split(fallback, ",") {
		set[v] = true
	}
	return set
}

func envInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func envInt64(key string, fallback int64) int64 {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return fallback
	}
	return n
}

func envDuration(key string, fallback time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback, nil
	}
	return ParseDuration(v)
}

// ParseDuration accepts both Go durations (e.g. "12h", "30s") and ISO-8601
// durations used by MicroProfile/Java (e.g. "PT12H", "PT2M", "PT30S", "P30D").
func ParseDuration(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if d, err := time.ParseDuration(s); err == nil {
		return d, nil
	}
	up := strings.ToUpper(s)
	if !strings.HasPrefix(up, "P") {
		return 0, fmt.Errorf("invalid duration %q", raw)
	}
	rest := up[1:]
	var total time.Duration
	inTime := false
	for len(rest) > 0 {
		if rest[0] == 'T' {
			inTime = true
			rest = rest[1:]
			continue
		}
		i := 0
		for i < len(rest) && ((rest[i] >= '0' && rest[i] <= '9') || rest[i] == '.') {
			i++
		}
		if i == 0 || i >= len(rest) {
			return 0, fmt.Errorf("invalid ISO-8601 duration %q", raw)
		}
		val, err := strconv.ParseFloat(rest[:i], 64)
		if err != nil {
			return 0, fmt.Errorf("invalid ISO-8601 duration %q: %w", raw, err)
		}
		unit := rest[i]
		rest = rest[i+1:]
		switch {
		case !inTime && unit == 'D':
			total += time.Duration(val * float64(24*time.Hour))
		case inTime && unit == 'H':
			total += time.Duration(val * float64(time.Hour))
		case inTime && unit == 'M':
			total += time.Duration(val * float64(time.Minute))
		case inTime && unit == 'S':
			total += time.Duration(val * float64(time.Second))
		default:
			return 0, fmt.Errorf("unsupported ISO-8601 unit %q in %q", string(unit), raw)
		}
	}
	return total, nil
}
