package testkit_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"qits.wohlben.eu/qits-eventstream-golib"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

func TestMain(m *testing.M) { testkit.Main(m) }

func TestDatabaseIsAPrivateMigratedSchema(t *testing.T) {
	ctx := context.Background()
	a, b := testkit.Database(t), testkit.Database(t)
	var schemaA, schemaB string
	if err := a.QueryRow(ctx, "select current_schema()").Scan(&schemaA); err != nil {
		t.Fatal(err)
	}
	if err := b.QueryRow(ctx, "select current_schema()").Scan(&schemaB); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(schemaA, "t_") || schemaA == schemaB {
		t.Fatalf("schemas %q and %q: want two distinct t_ schemas", schemaA, schemaB)
	}
	var applied int
	if err := a.QueryRow(ctx, "select count(*) from schema_migrations").Scan(&applied); err != nil {
		t.Fatal(err)
	}
	if applied == 0 {
		t.Fatal("no migration recorded")
	}
	if _, err := a.Exec(ctx, "select 1 from idp_user limit 1"); err != nil {
		t.Fatalf("the migrated tables are not there: %v", err)
	}
}

func TestStartWiresALocalService(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	if env.Cfg.Domain != "localhost" || env.Cfg.Issuer != "https://idp.qits.localhost" ||
		env.Cfg.EndpointBase != "http://dev-qits-idp:8080/idp" {
		t.Fatalf("cfg = %q %q %q", env.Cfg.Domain, env.Cfg.Issuer, env.Cfg.EndpointBase)
	}
	if env.URL != env.Server.URL || env.Handler == nil || env.Pool == nil || env.Publisher == nil {
		t.Fatalf("env not wired: %+v", env)
	}
	// Readiness probes the server's own anonymous surface.
	res, err := http.Get(env.URL + "/idp/q/health/ready")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), "idp anonymous surface") {
		t.Fatalf("ready = %d %s", res.StatusCode, body)
	}
}

func TestStartOnADomainAdoptsTheGivenClients(t *testing.T) {
	env := testkit.Start(t, testkit.Options{Domain: "example.org", Adopt: map[string]string{"dev-qits-kit": "kit-secret"}})
	if env.Cfg.EndpointBase != "https://idp.qits.example.org/idp" || env.Cfg.Issuer != "https://idp.qits.example.org" {
		t.Fatalf("cfg = %q %q", env.Cfg.EndpointBase, env.Cfg.Issuer)
	}
	form := url.Values{"grant_type": {"client_credentials"}}
	req, _ := http.NewRequest(http.MethodPost, env.URL+"/idp/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("dev-qits-kit", "kit-secret")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(res.Body).Decode(&tok)
	if res.StatusCode != http.StatusOK || tok.AccessToken == "" {
		t.Fatalf("token for the adopted client = %d %+v", res.StatusCode, tok)
	}
}

func TestFakePublisherRecordsEvents(t *testing.T) {
	var p testkit.FakePublisher
	for _, name := range []string{"UserDeleted", "Other"} {
		id, err := p.Publish(context.Background(), eventstream.Event{Name: name})
		if err != nil || id == "" {
			t.Fatalf("Publish = %q, %v", id, err)
		}
	}
	if len(p.Events) != 2 || p.Events[0].Name != "UserDeleted" || p.Events[1].Name != "Other" {
		t.Fatalf("events = %+v", p.Events)
	}
	if got := p.Take(); len(got) != 2 || len(p.Take()) != 0 {
		t.Fatalf("Take = %+v, want both events once", got)
	}
}
