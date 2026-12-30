package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-integrations-golib/db"
)

const (
	aDeviceKey    = "AAAABgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAc="
	anotherDevice = "AAAABgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAg="
)

// lostEverything is a platform as somebody with SSH and nothing else finds it: the service runs, and
// they can run its binary beside it.
type lostEverything struct {
	*bootServer
	t        *testing.T
	pool     *db.Pool
	enrolled atomic.Int32
}

func newLostEverything(t *testing.T) *lostEverything {
	t.Helper()
	bootEnv(t)
	l := &lostEverything{t: t}
	network := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/nodes/api/device-entrance":
			_, _ = io.WriteString(w, `{"node":{"id":"n1"}}`)
		case r.Method == http.MethodGet && r.URL.Path == "/nodes/api/devices":
			_, _ = io.WriteString(w, `{"devices":[]}`)
		case r.Method == http.MethodPost && r.URL.Path == "/nodes/api/devices":
			l.enrolled.Add(1)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"d1"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/nodes/api/devices/d1/connection":
			_, _ = io.WriteString(w, `{"device":"d1","address":"100.99.0.1","addressRange":"100.99.0.0/24","dns":"10.231.0.1","domain":"example.test","mtu":1280,
				"publicKey":"E","endpoint":"public.box.nodes.example.test:27812","allowedIps":["10.231.0.0/16"]}`)
		default:
			t.Errorf("nodes is asked %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(network.Close)
	t.Setenv("QITS_DOMAIN", bootDomain)
	t.Setenv("QITS_NODES_URL", network.URL+"/nodes")
	t.Setenv("QITS_EVENTSTREAM_ENABLED", "false")
	// The service mints its own bearer for nodes-control as this client.
	t.Setenv("QITS_IDP_SEED_CLIENT_ID", "dev-qits-idp-goservice")
	t.Setenv("QITS_IDP_SEED_CLIENT_SECRET", "s")
	l.bootServer = bootStart(t, bootLoadConfig(t))
	pool, err := pgxpool.New(t.Context(), strings.Replace(os.Getenv("QITS_RESOURCE_DB_URL"), "currentSchema", "search_path", 1))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	l.pool = &db.Pool{Pool: pool}
	return l
}

// runs is the binary with these arguments, beside the service.
func (l *lostEverything) runs(args ...string) (code int, stdout, stderr string) {
	l.t.Helper()
	var out, errs bytes.Buffer
	code = command(l.t.Context(), args, &out, &errs)
	return code, out.String(), errs.String()
}

func (l *lostEverything) post(path string, body map[string]any) (int, map[string]any) {
	l.t.Helper()
	raw, _ := json.Marshal(body)
	res, err := http.Post(l.url(path), "application/json", bytes.NewReader(raw))
	if err != nil {
		l.t.Fatal(err)
	}
	defer res.Body.Close()
	var answer map[string]any
	_ = json.NewDecoder(res.Body).Decode(&answer)
	return res.StatusCode, answer
}

var privateLink = regexp.MustCompile(`'https://idp\.qits\.wohlben\.eu/idp/join/#t=(qits_idp_[^']+)'`)

func linkIn(t *testing.T, stdout string) string {
	t.Helper()
	m := privateLink.FindStringSubmatch(stdout)
	if m == nil {
		t.Fatalf("no link in\n%s", stdout)
	}
	return m[1]
}

func (l *lostEverything) tokens() []domain.Invitation {
	l.t.Helper()
	list, err := domain.NewRegisterTokens(l.pool).List(l.t.Context())
	if err != nil {
		l.t.Fatal(err)
	}
	return list
}

// The way back, whole (qits-5482): one command, its link connects the device, and the same link makes the
// account. Then the user it made connects a further device by the command with their name.
func TestWhoeverHasOnlySSHGetsBackIn(t *testing.T) {
	l := newLostEverything(t)

	code, out, errs := l.runs("connect-device")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	for _, want := range []string{"makes a new account, an admin", "ssh -D 1080", `--user-data-dir="$HOME/qits-connect" --proxy-server=socks5://127.0.0.1:1080`, "An earlier one stays good until its own end", "no public address"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output does not say %q:\n%s", want, out)
		}
	}
	token := linkIn(t, out)
	made := l.tokens()
	if len(made) != 1 || made[0].MintedBy != "the server" || made[0].MintedByName != "the server" || made[0].Purpose.String() != "INVITATION" ||
		time.Until(made[0].ExpiresAt) > time.Hour {
		t.Fatalf("the list has %+v", made)
	}

	status, joined := l.post("/idp/join/redeem", map[string]any{"token": token, "publicKey": aDeviceKey, "name": "new-laptop"})
	if status != http.StatusCreated || l.enrolled.Load() != 1 {
		t.Fatalf("the join answered %d %v", status, joined)
	}
	if status, answer := l.post("/idp/api/auth/register", map[string]any{"username": "alice", "token": token, "keepDevice": true}); status != http.StatusOK {
		t.Fatalf("the registration answered %d %v", status, answer)
	}
	var admin bool
	if err := l.pool.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM idp_user u JOIN idp_user_role r ON r.user_id = u.id WHERE u.username = 'alice' AND r.role = 'qits:admin')`).Scan(&admin); err != nil || !admin {
		t.Errorf("alice is no admin (%v)", err)
	}
	if used := l.tokens()[0]; used.State.String() != "USED" {
		t.Errorf("the token stays %s", used.State)
	}

	code, out, errs = l.runs("connect-device", "--user", "alice")
	if code != 0 || !strings.Contains(out, "one device of alice") {
		t.Fatalf("exit %d: %s%s", code, out, errs)
	}
	token = linkIn(t, out)
	if status, answer := l.post("/idp/join/redeem", map[string]any{"token": token, "publicKey": anotherDevice, "name": "new-phone"}); status != http.StatusCreated {
		t.Errorf("the join answered %d %v", status, answer)
	}
	if last := l.tokens()[0]; last.Purpose.String() != "DEVICE" || last.MintedBy != "the server" || last.Username == nil || *last.Username != "alice" {
		t.Errorf("the list has %+v", last)
	}

	// The service's log has both, and neither of the tokens.
	bootWaitFor(t, "the log to have both", func() bool {
		return strings.Count(l.logs.String(), "a register token was made on the server") == 2
	})
	if logs := l.logs.String(); strings.Contains(logs, token) || !strings.Contains(logs, "user=alice") {
		t.Errorf("the log:\n%s", logs)
	}
}

// Nothing is made by a slip, and a name nobody has is answered with those there are.
func TestConnectDeviceRefuses(t *testing.T) {
	l := newLostEverything(t)
	if code, _, errs := l.runs("connect-device", "--user", "alice"); code != 1 || !strings.Contains(errs, "there is no user yet") {
		t.Errorf("exit %d: %s", code, errs)
	}
	if _, err := l.pool.Exec(t.Context(), `INSERT INTO idp_user (id, username, created_at) VALUES (gen_random_uuid(), 'bob', now())`); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := l.runs("connect-device", "--user", "alice"); code != 1 || !strings.Contains(errs, "There are: bob") {
		t.Errorf("exit %d: %s", code, errs)
	}
	for _, args := range [][]string{{"connect-device", "--user", ""}, {"connect-device", "--user", " "}, {"connect-device", "--user"}, {"connect-device", "alice"},
		{"connect-device", "--ttl", "1h"}, {"connect-device", "--help"}, {"serve"}, {"--help"}} {
		if code, out, errs := l.runs(args...); code != 2 || out != "" || !strings.Contains(errs, "usage:") {
			t.Errorf("%q: exit %d %s", args, code, errs)
		}
	}
	if made := l.tokens(); len(made) != 0 {
		t.Errorf("made %+v", made)
	}
}

// The public link comes first when its page answers. When it does not, the output says so and still has
// the private one. Either way the token opens the path of the service, as every other one does.
func TestConnectDeviceShowsThePublicPageWhenItAnswers(t *testing.T) {
	for _, answers := range []bool{true, false} {
		l := newLostEverything(t)
		ctx, leave := context.WithCancel(t.Context())
		public := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/connect/" || !strings.HasPrefix(r.URL.Query().Get("k"), "qk1.") {
				t.Errorf("%s %s", r.Method, r.URL)
			}
			if !answers {
				w.WriteHeader(http.StatusUnauthorized) // what the ingress says while the path is closed
				leave()                                // instead of the 45 s
			}
		}))
		t.Cleanup(public.Close)
		at, err := url.Parse(public.URL)
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("QITS_PUBLIC_ENDPOINT_HOST", at.Hostname())
		t.Setenv("QITS_PUBLIC_ENDPOINT_PORT", at.Port())
		roots := x509.NewCertPool()
		roots.AddCert(public.Certificate())

		var out bytes.Buffer
		if err := connectDevice(ctx, "", &out, io.Discard, roots); err != nil {
			t.Fatal(err)
		}
		leave()

		token := linkIn(t, out.String())
		if has := strings.Contains(out.String(), public.URL+"/connect/?k=") && strings.Contains(out.String(), "#t="+token+"\n"); has != answers {
			t.Errorf("answers %v, public link shown %v:\n%s", answers, has, out.String())
		}
		if says := strings.Contains(out.String(), "does not answer"); says == answers {
			t.Errorf("answers %v:\n%s", answers, out.String())
		}
		if open, err := domain.NewRegisterTokens(l.pool).DoorOpen(t.Context()); err != nil || !open {
			t.Errorf("the path stays closed for it: %v", err)
		}
	}
}

func TestConnectDevicePrintsCLISha256WhenArtifactsAnswers(t *testing.T) {
	l := newLostEverything(t)
	const sha = "a5d7dd70867a55a0ff5a50214d5688e5598b07268b2597a651dc7b1de1ba371e"
	art := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/artifacts/api/repositories/daemons/daemons/qits-platform-access-cli/versions" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"versions":[{"version":"2026.1230.1","digest":"sha256:`+sha+`"}]}`)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(art.Close)
	t.Setenv("QITS_ARTIFACTS_URL", art.URL)

	code, out, errs := l.runs("connect-device")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	if !strings.Contains(out, "CLI download SHA-256:") || !strings.Contains(out, "linux-amd64  2026.1230.1  "+sha) {
		t.Errorf("missing CLI SHA-256 in output:\n%s", out)
	}

	// Still succeeds when qits-artifacts is unreachable
	art.Close()
	code, out, errs = l.runs("connect-device")
	if code != 0 {
		t.Fatalf("exit %d when artifacts down: %s", code, errs)
	}
	if strings.Contains(out, "CLI download SHA-256:") {
		t.Errorf("unexpected CLI SHA-256 when artifacts down:\n%s", out)
	}
}
