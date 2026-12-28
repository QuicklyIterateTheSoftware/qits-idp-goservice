package config

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

// cfgEnvKeys is every variable Load reads; cfgClear blanks them all so the
// host environment can never leak into a case.
var cfgEnvKeys = []string{
	"QITS_ENVIRONMENT", "QITS_DOMAIN", "QITS_IDP_ENDPOINT_BASE",
	"QITS_PUBLIC_ENDPOINT_HOST", "QITS_PUBLIC_ENDPOINT_PORT", "QITS_NETWORK_ACCESS_URL", "QITS_NODES_URL",
	"QITS_IDP_SIGNING_KEY_BITS", "QITS_IDP_TOKEN_TTL_SECONDS", "QITS_IDP_TOKEN_INTROSPECTION_JWT_TTL_SECONDS",
	"QITS_IDP_TOKEN_MAX_EXPIRES_IN_SECONDS", "QITS_IDP_TOKEN_EXCHANGE_TTL_SECONDS", "QITS_IDP_TOKEN_EXCHANGE_ACTORS",
	"QITS_IDP_WORKSTATION_AUTHORIZATION_CODE_TTL", "QITS_IDP_CLI_AUTHORIZATION_CODE_TTL",
	"QITS_IDP_DEV_SPA_AUTHORIZATION_CODE_TTL", "QITS_IDP_SPA_AUTHORIZATION_CODE_TTL",
	"QITS_IDP_WORKSTATION_REFRESH_TOKEN_TTL", "QITS_IDP_SESSION_TTL", "QITS_IDP_DEVICE_IDLE_TTL",
	"QITS_IDP_DEVICE_ABSOLUTE_TTL", "QITS_IDP_DEVICE_REUSE_GRACE",
	"QITS_IDP_WORKSTATION_ACCESS_TOKEN_TTL_SECONDS", "QITS_IDP_CLI_ACCESS_TOKEN_TTL_SECONDS",
	"QITS_IDP_CLIENTS", "QITS_TLS_CERT_FILE", "QITS_TLS_KEY_FILE", "QITS_INGRESS_TLS_ENABLED",
	"QITS_SERVED_HOSTS", "QITS_EVENTSTREAM_ENABLED", "QITS_EVENTS_URL",
	"QITS_IDP_WEBAUTHN_CHALLENGE_KEY", "QUARKUS_HTTP_AUTH_SESSION_ENCRYPTION_KEY",
	"QITS_IDP_WORKSTATION_CLIENT_ID", "QITS_IDP_CLI_CLIENT_ID", "QITS_IDP_DEV_SPA_CLIENT_ID",
	"QITS_IDP_SPA_CLIENT_ID", "QITS_IDP_ANDROID_CLIENT_ID", "QITS_IDP_WEBAUTHN_RP_NAME",
	"QITS_IDP_WEBAUTHN_CHALLENGE_COOKIE_NAME", "QITS_IDP_SEED_CLIENT_ID", "QITS_IDP_SEED_CLIENT_SECRET",
	"QITS_RESOURCE_IDP_CLIENT_ID", "QITS_RESOURCE_IDP_CLIENT_SECRET", "QITS_IDP_ONBOARDING_APPLICATION",
	"QITS_IDP_PUBLIC_ENDPOINT_REGISTRARS", "QITS_IDP_SERVICE_CLIENT_MANAGERS", "QITS_IDP_SERVICE_CLIENT_COLLECTORS",
	"QITS_IDP_REGISTER_TOKEN_MINTERS",
	"QITS_HTTP_ADDR", "QITS_TLS_ADDR", "QITS_IDP_WEBUI_DIR",
}

func cfgClear(t *testing.T) {
	t.Helper()
	for _, k := range cfgEnvKeys {
		t.Setenv(k, "")
	}
}

func cfgLoad(t *testing.T, env map[string]string) Config {
	t.Helper()
	cfgClear(t)
	for k, v := range env {
		t.Setenv(k, v)
	}
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return c
}

func TestLoadDefaults(t *testing.T) {
	c := cfgLoad(t, nil)
	checks := []struct {
		name      string
		got, want any
	}{
		{"Environment", c.Environment, "dev"},
		{"Domain", c.Domain, "localhost"},
		{"Issuer", c.Issuer, "https://idp.qits.localhost"},
		{"EndpointBase", c.EndpointBase, "http://dev-qits-idp:8080/idp"},
		{"SigningKeyBits", c.SigningKeyBits, 2048},
		{"TokenTTL", c.TokenTTL, time.Hour},
		{"TokenIntrospectionJWTTTL", c.TokenIntrospectionJWTTTL, 5 * time.Minute},
		{"TokenMaxExpiresInSeconds", c.TokenMaxExpiresInSeconds, int64(86400)},
		{"TokenExchangeTTL", c.TokenExchangeTTL, 5 * time.Minute},
		{"TokenExchangeActors", c.TokenExchangeActors, map[string]bool{"dev-qits-egress-goservice": true, "dev-qits-egress": true}},
		{"ServiceProjectRegistrars", c.ServiceProjectRegistrars, map[string]bool{"dev-qits-deployments-goservice": true}},
		{"PublicEndpointRegistrars", c.PublicEndpointRegistrars, map[string]bool{"dev-qits-deployments-goservice": true}},
		{"ServiceClientManagers", c.ServiceClientManagers, map[string]bool{"dev-qits-deployments-goservice": true, "dev-qits-bootstrap": true}},
		{"ServiceClientCollectors", c.ServiceClientCollectors, map[string]bool{"dev-qits-orchestrator-goservice": true}},
		{"RegisterTokenMinters", c.RegisterTokenMinters, map[string]bool{"dev-qits-bootstrap": true}},
		{"RefreshTokenTTL", c.RefreshTokenTTL, 720 * time.Hour},
		{"SessionTTL", c.SessionTTL, 12 * time.Hour},
		{"DeviceIdleTTL", c.DeviceIdleTTL, 720 * time.Hour},
		{"DeviceAbsoluteTTL", c.DeviceAbsoluteTTL, 2160 * time.Hour},
		{"DeviceReuseGrace", c.DeviceReuseGrace, 30 * time.Second},
		{"WorkstationClient", c.WorkstationClient, PublicClient{"qits-git-workstation", PublicClientWorkstation, 2 * time.Minute, 15 * time.Minute}},
		{"CLIClient", c.CLIClient, PublicClient{"qits-cli", PublicClientCLI, 5 * time.Minute, 15 * time.Minute}},
		{"DevSPAClient", c.DevSPAClient, PublicClient{"qits-landing-dev", PublicClientDevSPA, 2 * time.Minute, 15 * time.Minute}},
		{"SPAClient", c.SPAClient, PublicClient{"qits-spa", PublicClientSPA, 2 * time.Minute, 15 * time.Minute}},
		{"AndroidClient", c.AndroidClient, PublicClient{"qits-android", PublicClientAndroid, 5 * time.Minute, 15 * time.Minute}},
		{"WebAuthnRPName", c.WebAuthnRPName, "qits platform"},
		{"WebAuthnChallengeKey", c.WebAuthnChallengeKey, ""},
		{"ChallengeCookieName", c.ChallengeCookieName, "_quarkus_webauthn_challenge"},
		{"SeedClientID", c.SeedClientID, ""},
		{"SelfClientID", c.SelfClientID, ""},
		{"OnboardingApplication", c.OnboardingApplication, "qits-onboarding"},
		{"PlainAddr", c.PlainAddr, ":8080"},
		{"TLSAddr", c.TLSAddr, ":443"},
		{"TLSEnabled", c.TLSEnabled, false},
		{"ServedHosts", len(c.ServedHosts), 0},
		{"AdoptClientIDs", len(c.AdoptClientIDs), 0},
		{"AdoptSecrets", len(c.AdoptSecrets), 0},
		{"ShutdownDelay", c.ShutdownDelay, 5 * time.Second},
		{"DBRetryDeadline", c.DBRetryDeadline, 15 * time.Second},
		{"EventstreamEnabled", c.EventstreamEnabled, true},
		{"EventsURL", c.EventsURL, ""},
		{"WebUIDir", c.WebUIDir, "/work/webui"},
	}
	for _, ch := range checks {
		if !reflect.DeepEqual(ch.got, ch.want) {
			t.Errorf("%s = %#v, want %#v", ch.name, ch.got, ch.want)
		}
	}
}

func TestLoadOverrides(t *testing.T) {
	c := cfgLoad(t, map[string]string{
		"QITS_ENVIRONMENT":                              "prod",
		"QITS_DOMAIN":                                   "  Example.COM ",
		"QITS_IDP_SIGNING_KEY_BITS":                     "4096",
		"QITS_IDP_TOKEN_TTL_SECONDS":                    "60",
		"QITS_IDP_TOKEN_INTROSPECTION_JWT_TTL_SECONDS":  "10",
		"QITS_IDP_TOKEN_MAX_EXPIRES_IN_SECONDS":         "1000",
		"QITS_IDP_TOKEN_EXCHANGE_TTL_SECONDS":           "20",
		"QITS_IDP_TOKEN_EXCHANGE_ACTORS":                " a , ,b,a ",
		"QITS_IDP_WORKSTATION_AUTHORIZATION_CODE_TTL":   "PT1M",
		"QITS_IDP_CLI_AUTHORIZATION_CODE_TTL":           "90s",
		"QITS_IDP_DEV_SPA_AUTHORIZATION_CODE_TTL":       "PT3M",
		"QITS_IDP_SPA_AUTHORIZATION_CODE_TTL":           "4m",
		"QITS_IDP_WORKSTATION_REFRESH_TOKEN_TTL":        "P30D",
		"QITS_IDP_SESSION_TTL":                          "PT1H30M",
		"QITS_IDP_DEVICE_IDLE_TTL":                      "24h",
		"QITS_IDP_DEVICE_ABSOLUTE_TTL":                  "48h",
		"QITS_IDP_DEVICE_REUSE_GRACE":                   "PT0.5S",
		"QITS_IDP_WORKSTATION_ACCESS_TOKEN_TTL_SECONDS": "100",
		"QITS_IDP_CLI_ACCESS_TOKEN_TTL_SECONDS":         "200",
		"QITS_IDP_WORKSTATION_CLIENT_ID":                "ws",
		"QITS_IDP_CLI_CLIENT_ID":                        "cli",
		"QITS_IDP_DEV_SPA_CLIENT_ID":                    "dev",
		"QITS_IDP_SPA_CLIENT_ID":                        "spa",
		"QITS_IDP_ANDROID_CLIENT_ID":                    "android",
		"QITS_IDP_WEBAUTHN_RP_NAME":                     "rp",
		"QITS_IDP_WEBAUTHN_CHALLENGE_KEY":               "key",
		"QITS_IDP_WEBAUTHN_CHALLENGE_COOKIE_NAME":       "ck",
		"QITS_IDP_SEED_CLIENT_ID":                       " seed ",
		"QITS_IDP_SEED_CLIENT_SECRET":                   " sec ",
		"QITS_RESOURCE_IDP_CLIENT_ID":                   " self ",
		"QITS_RESOURCE_IDP_CLIENT_SECRET":               "selfsec",
		"QITS_IDP_ONBOARDING_APPLICATION":               "ob",
		"QITS_HTTP_ADDR":                                ":9090",
		"QITS_TLS_ADDR":                                 ":9443",
		"QITS_SERVED_HOSTS":                             " h1 ,, h2 ",
		"QITS_IDP_WEBUI_DIR":                            "/ui",
	})
	if c.Environment != "prod" || c.Domain != "example.com" || c.Issuer != "https://idp.qits.example.com" {
		t.Errorf("identity: %q %q %q", c.Environment, c.Domain, c.Issuer)
	}
	if c.EndpointBase != "https://idp.qits.example.com/idp" {
		t.Errorf("EndpointBase = %q", c.EndpointBase)
	}
	if c.SigningKeyBits != 4096 || c.TokenTTL != time.Minute || c.TokenIntrospectionJWTTTL != 10*time.Second ||
		c.TokenMaxExpiresInSeconds != 1000 || c.TokenExchangeTTL != 20*time.Second {
		t.Errorf("token settings: %+v", c)
	}
	if !reflect.DeepEqual(c.TokenExchangeActors, map[string]bool{"a": true, "b": true}) {
		t.Errorf("actors = %v", c.TokenExchangeActors)
	}
	if c.WorkstationClient != (PublicClient{"ws", PublicClientWorkstation, time.Minute, 100 * time.Second}) ||
		c.CLIClient != (PublicClient{"cli", PublicClientCLI, 90 * time.Second, 200 * time.Second}) ||
		c.DevSPAClient != (PublicClient{"dev", PublicClientDevSPA, 3 * time.Minute, 200 * time.Second}) ||
		c.SPAClient != (PublicClient{"spa", PublicClientSPA, 4 * time.Minute, 200 * time.Second}) ||
		c.AndroidClient != (PublicClient{"android", PublicClientAndroid, 90 * time.Second, 200 * time.Second}) {
		t.Errorf("clients: %+v %+v %+v %+v %+v", c.WorkstationClient, c.CLIClient, c.DevSPAClient, c.SPAClient, c.AndroidClient)
	}
	if c.RefreshTokenTTL != 720*time.Hour || c.SessionTTL != 90*time.Minute || c.DeviceIdleTTL != 24*time.Hour ||
		c.DeviceAbsoluteTTL != 48*time.Hour || c.DeviceReuseGrace != 500*time.Millisecond {
		t.Errorf("lifetimes: %v %v %v %v %v", c.RefreshTokenTTL, c.SessionTTL, c.DeviceIdleTTL, c.DeviceAbsoluteTTL, c.DeviceReuseGrace)
	}
	if c.WebAuthnRPName != "rp" || c.WebAuthnChallengeKey != "key" || c.ChallengeCookieName != "ck" {
		t.Errorf("webauthn: %q %q %q", c.WebAuthnRPName, c.WebAuthnChallengeKey, c.ChallengeCookieName)
	}
	// ids are trimmed, secrets are kept verbatim
	if c.SeedClientID != "seed" || c.SeedClientSecret != " sec " || c.SelfClientID != "self" || c.SelfClientSecret != "selfsec" {
		t.Errorf("seed/self: %q %q %q %q", c.SeedClientID, c.SeedClientSecret, c.SelfClientID, c.SelfClientSecret)
	}
	if c.OnboardingApplication != "ob" || c.OnboardingClientID() != "prod-ob" {
		t.Errorf("onboarding: %q %q", c.OnboardingApplication, c.OnboardingClientID())
	}
	if c.PlainAddr != ":9090" || c.TLSAddr != ":9443" || c.WebUIDir != "/ui" || !reflect.DeepEqual(c.ServedHosts, []string{"h1", "h2"}) {
		t.Errorf("ingress: %q %q %q %v", c.PlainAddr, c.TLSAddr, c.WebUIDir, c.ServedHosts)
	}
}

func TestLoadEndpointBase(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"no domain: in-network alias", map[string]string{"QITS_ENVIRONMENT": "ci"}, "http://ci-qits-idp:8080/idp"},
		{"domain: public host", map[string]string{"QITS_DOMAIN": "x.y"}, "https://idp.qits.x.y/idp"},
		{"explicit, trailing slashes trimmed", map[string]string{"QITS_DOMAIN": "x.y", "QITS_IDP_ENDPOINT_BASE": " http://idp:1/idp// "}, "http://idp:1/idp"},
		{"explicit only slashes falls back", map[string]string{"QITS_IDP_ENDPOINT_BASE": "///"}, "http://dev-qits-idp:8080/idp"},
	}
	for _, c := range cases {
		if got := cfgLoad(t, c.env).EndpointBase; got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestLoadExchangeActorsDefaultFollowsEnvironment(t *testing.T) {
	c := cfgLoad(t, map[string]string{"QITS_ENVIRONMENT": "prod", "QITS_IDP_TOKEN_EXCHANGE_ACTORS": "   "})
	if !reflect.DeepEqual(c.TokenExchangeActors, map[string]bool{"prod-qits-egress-goservice": true, "prod-qits-egress": true}) {
		t.Errorf("actors = %v", c.TokenExchangeActors)
	}
}

func TestLoadPublicEndpointRegistrars(t *testing.T) {
	for value, want := range map[string]map[string]bool{
		"  ":       {"prod-qits-deployments-goservice": true},
		" a ,, b ": {"a": true, "b": true},
		",":        {},
	} {
		c := cfgLoad(t, map[string]string{"QITS_ENVIRONMENT": "prod", "QITS_IDP_PUBLIC_ENDPOINT_REGISTRARS": value})
		if !reflect.DeepEqual(c.PublicEndpointRegistrars, want) {
			t.Errorf("%q: %v, want %v", value, c.PublicEndpointRegistrars, want)
		}
	}
}

func TestLoadServiceProjectRegistrars(t *testing.T) {
	for value, want := range map[string]map[string]bool{
		"  ":       {"prod-qits-deployments-goservice": true},
		" a ,, b ": {"a": true, "b": true},
		",":        {},
	} {
		c := cfgLoad(t, map[string]string{"QITS_ENVIRONMENT": "prod", "QITS_IDP_SERVICE_PROJECT_REGISTRARS": value})
		if !reflect.DeepEqual(c.ServiceProjectRegistrars, want) {
			t.Errorf("%q: %v, want %v", value, c.ServiceProjectRegistrars, want)
		}
	}
}

// A list without a name must not lock the deployer and the bootstrap out.
func TestLoadServiceClientManagersAndCollectors(t *testing.T) {
	managers := map[string]bool{"prod-qits-deployments-goservice": true, "prod-qits-bootstrap": true}
	collectors := map[string]bool{"prod-qits-orchestrator-goservice": true}
	minters := map[string]bool{"prod-qits-bootstrap": true}
	named := map[string]bool{"a": true, "b": true}
	for value, want := range map[string][3]map[string]bool{
		"":         {managers, collectors, minters},
		" , ":      {managers, collectors, minters},
		" a ,, b ": {named, named, named},
	} {
		c := cfgLoad(t, map[string]string{"QITS_ENVIRONMENT": "prod", "QITS_IDP_SERVICE_CLIENT_MANAGERS": value, "QITS_IDP_SERVICE_CLIENT_COLLECTORS": value, "QITS_IDP_REGISTER_TOKEN_MINTERS": value})
		if got := [3]map[string]bool{c.ServiceClientManagers, c.ServiceClientCollectors, c.RegisterTokenMinters}; !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %v, want %v", value, got, want)
		}
	}
}

func TestLoadNumericFallbackOnGarbage(t *testing.T) {
	c := cfgLoad(t, map[string]string{
		"QITS_IDP_SIGNING_KEY_BITS":                    "many",
		"QITS_IDP_TOKEN_TTL_SECONDS":                   "1h",
		"QITS_IDP_TOKEN_INTROSPECTION_JWT_TTL_SECONDS": "x",
		"QITS_IDP_TOKEN_MAX_EXPIRES_IN_SECONDS":        "1.5",
		"QITS_IDP_TOKEN_EXCHANGE_TTL_SECONDS":          "  ",
	})
	if c.SigningKeyBits != 2048 || c.TokenTTL != time.Hour || c.TokenIntrospectionJWTTTL != 5*time.Minute ||
		c.TokenMaxExpiresInSeconds != 86400 || c.TokenExchangeTTL != 5*time.Minute {
		t.Errorf("fallbacks not applied: %+v", c)
	}
}

func TestLoadInvalidDurationNamesTheVariable(t *testing.T) {
	vars := []string{
		"QITS_IDP_WORKSTATION_AUTHORIZATION_CODE_TTL", "QITS_IDP_CLI_AUTHORIZATION_CODE_TTL",
		"QITS_IDP_DEV_SPA_AUTHORIZATION_CODE_TTL", "QITS_IDP_SPA_AUTHORIZATION_CODE_TTL",
		"QITS_IDP_WORKSTATION_REFRESH_TOKEN_TTL", "QITS_IDP_SESSION_TTL", "QITS_IDP_DEVICE_IDLE_TTL",
		"QITS_IDP_DEVICE_ABSOLUTE_TTL", "QITS_IDP_DEVICE_REUSE_GRACE",
	}
	for _, v := range vars {
		cfgClear(t)
		t.Setenv(v, "soon")
		_, err := Load()
		if err == nil || !strings.HasPrefix(err.Error(), v+": ") {
			t.Errorf("%s: err = %v", v, err)
		}
	}
}

func TestLoadTLS(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want bool
	}{
		{"nothing", nil, false},
		{"cert only", map[string]string{"QITS_TLS_CERT_FILE": "/c"}, true},
		{"key only", map[string]string{"QITS_TLS_KEY_FILE": "/k"}, true},
		{"explicit true", map[string]string{"QITS_INGRESS_TLS_ENABLED": "TRUE"}, true},
		{"explicit 1", map[string]string{"QITS_INGRESS_TLS_ENABLED": "1"}, true},
		{"explicit false beats files", map[string]string{"QITS_TLS_CERT_FILE": "/c", "QITS_INGRESS_TLS_ENABLED": "false"}, false},
		{"explicit garbage is false", map[string]string{"QITS_TLS_CERT_FILE": "/c", "QITS_INGRESS_TLS_ENABLED": "yes"}, false},
	}
	for _, c := range cases {
		if got := cfgLoad(t, c.env).TLSEnabled; got != c.want {
			t.Errorf("%s: TLSEnabled = %v, want %v", c.name, got, c.want)
		}
	}
	c := cfgLoad(t, map[string]string{"QITS_TLS_CERT_FILE": " /c ", "QITS_TLS_KEY_FILE": " /k "})
	if c.CertFile != "/c" || c.KeyFile != "/k" {
		t.Errorf("files = %q %q", c.CertFile, c.KeyFile)
	}
}

func TestLoadEventstreamAndURL(t *testing.T) {
	cases := []struct {
		env  string
		want bool
	}{{"", true}, {"true", true}, {"1", true}, {"TrUe", true}, {"false", false}, {"0", false}, {"nope", false}}
	for _, c := range cases {
		if got := cfgLoad(t, map[string]string{"QITS_EVENTSTREAM_ENABLED": c.env}).EventstreamEnabled; got != c.want {
			t.Errorf("QITS_EVENTSTREAM_ENABLED=%q: %v, want %v", c.env, got, c.want)
		}
	}
	if got := cfgLoad(t, map[string]string{"QITS_DOMAIN": "x.y"}).EventsURL; got != "https://events.qits.x.y" {
		t.Errorf("derived events URL = %q", got)
	}
	if got := cfgLoad(t, map[string]string{"QITS_DOMAIN": "x.y", "QITS_EVENTS_URL": " http://ev:1/// "}).EventsURL; got != "http://ev:1" {
		t.Errorf("explicit events URL = %q", got)
	}
	if got := cfgLoad(t, map[string]string{"QITS_EVENTS_URL": "http://ev:1"}).EventsURL; got != "http://ev:1" {
		t.Errorf("explicit without domain = %q", got)
	}
}

func TestLoadChallengeKeyFallsBackToQuarkusKey(t *testing.T) {
	if got := cfgLoad(t, map[string]string{"QUARKUS_HTTP_AUTH_SESSION_ENCRYPTION_KEY": "legacy"}).WebAuthnChallengeKey; got != "legacy" {
		t.Errorf("legacy key = %q", got)
	}
	got := cfgLoad(t, map[string]string{"QUARKUS_HTTP_AUTH_SESSION_ENCRYPTION_KEY": "legacy", "QITS_IDP_WEBAUTHN_CHALLENGE_KEY": "new"}).WebAuthnChallengeKey
	if got != "new" {
		t.Errorf("key = %q", got)
	}
}

func TestLoadAdoptedClients(t *testing.T) {
	c := cfgLoad(t, map[string]string{
		"QITS_IDP_CLIENTS":                   " dev-qits-ci, ,prod-x ,nosecret",
		"QITS_IDP_CLIENT_DEV_QITS_CI_SECRET": "s1",
		"QITS_IDP_CLIENT_PROD_X_SECRET":      "s2",
	})
	if !reflect.DeepEqual(c.AdoptClientIDs, []string{"dev-qits-ci", "prod-x", "nosecret"}) {
		t.Errorf("ids = %v", c.AdoptClientIDs)
	}
	if !reflect.DeepEqual(c.AdoptSecrets, map[string]string{"dev-qits-ci": "s1", "prod-x": "s2"}) {
		t.Errorf("secrets = %v", c.AdoptSecrets)
	}
}

func TestDomainHelpers(t *testing.T) {
	local := Config{Domain: "localhost"}
	if !local.Local() || local.CanonicalOrigin() != "http://localhost:8080" || local.CanonicalAuthority() != "localhost:8080" {
		t.Errorf("local: %v %q %q", local.Local(), local.CanonicalOrigin(), local.CanonicalAuthority())
	}
	remote := Config{Domain: "example.com"}
	if remote.Local() || remote.CanonicalOrigin() != "https://idp.qits.example.com" || remote.CanonicalAuthority() != "idp.qits.example.com" {
		t.Errorf("remote: %v %q %q", remote.Local(), remote.CanonicalOrigin(), remote.CanonicalAuthority())
	}
}

func TestPublicClientLookup(t *testing.T) {
	c := cfgLoad(t, nil)
	want := map[string]PublicClientKind{
		"qits-git-workstation": PublicClientWorkstation,
		"qits-cli":             PublicClientCLI,
		"qits-landing-dev":     PublicClientDevSPA,
		"qits-spa":             PublicClientSPA,
		"qits-android":         PublicClientAndroid,
	}
	for id, kind := range want {
		pc, ok := c.PublicClientByID(id)
		if !ok || pc.ID != id || pc.Kind != kind || !c.IsPublicClient(id) {
			t.Errorf("%s: %+v %v", id, pc, ok)
		}
	}
	for _, id := range []string{"", "dev-qits-ci", "QITS-CLI", "dyn-1"} {
		if pc, ok := c.PublicClientByID(id); ok || pc != (PublicClient{}) || c.IsPublicClient(id) {
			t.Errorf("%q wrongly public: %+v", id, pc)
		}
	}
	if AndroidRedirectURI != "http://127.0.0.1/qits-android/callback" {
		t.Errorf("AndroidRedirectURI = %q", AndroidRedirectURI)
	}
}

func TestParseDuration(t *testing.T) {
	ok := map[string]time.Duration{
		"12h":        12 * time.Hour,
		" 30s ":      30 * time.Second,
		"1h30m":      90 * time.Minute,
		"PT12H":      12 * time.Hour,
		"pt2m":       2 * time.Minute,
		"PT30S":      30 * time.Second,
		"P30D":       720 * time.Hour,
		"P1DT12H":    36 * time.Hour,
		"PT1H30M15S": time.Hour + 30*time.Minute + 15*time.Second,
		"PT0.5S":     500 * time.Millisecond,
		"PT1.5H":     90 * time.Minute,
		"P0D":        0,
		"P":          0,
		"PT":         0,
	}
	for in, want := range ok {
		got, err := ParseDuration(in)
		if err != nil || got != want {
			t.Errorf("ParseDuration(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	bad := []string{
		"", "soon", "12", "-", "PT12", "PTH", "P1", "P1Y", "P1M", "P1W", "PT1D", "P1H", "PT1X",
		"P1.2.3D", "PT..S", "1 hour", "T12H",
	}
	for _, in := range bad {
		if d, err := ParseDuration(in); err == nil {
			t.Errorf("ParseDuration(%q) = %v, want error", in, d)
		}
	}
}

func TestThePublicOrigin(t *testing.T) {
	for _, c := range []struct{ host, port, want string }{
		{"", "", ""}, {"", "8443", ""}, {"p.example.test", "443", "https://p.example.test"}, {"p.example.test", "8443", "https://p.example.test:8443"},
	} {
		t.Setenv("QITS_PUBLIC_ENDPOINT_HOST", c.host)
		t.Setenv("QITS_PUBLIC_ENDPOINT_PORT", c.port)
		cfg, err := Load()
		if err != nil || cfg.PublicOrigin != c.want {
			t.Errorf("%s:%s is %q, want %q (%v)", c.host, c.port, cfg.PublicOrigin, c.want, err)
		}
	}
}
