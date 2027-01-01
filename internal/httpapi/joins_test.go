package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/connect"
	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

const (
	registerTokensDoor = "/idp/api/register-tokens"
	deviceTokensDoor   = "/idp/api/device-tokens"
	joinKey            = "AAAABgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAc="
)

func joinBody(token, key string) string {
	raw, _ := json.Marshal(map[string]string{"token": token, "publicKey": key, "name": "pixel-8"})
	return string(raw)
}

// Criterion 1 as a person goes through it on the private side: link, join, register with a passkey and
// with a password.
func TestAnInvitationConnectsAndThenRegisters(t *testing.T) {
	for _, how := range []string{"passkey", "password"} {
		t.Run(how, func(t *testing.T) {
			e := admStart(t)
			minted := e.do(http.MethodPost, registerTokensDoor, `{"connect":true}`, admAuth(e.sysBasic()))
			admExpect(t, "mint", minted, http.StatusCreated)
			token := minted.str("token")
			if minted.str("privateUrl") != e.Cfg.CanonicalOrigin()+"/idp/join/#t="+token || minted.obj()["publicOpen"] != false {
				t.Errorf("without a public host: %s", minted.raw)
			}
			if _, ok := minted.obj()["publicUrl"]; ok || minted.header.Get("Cache-Control") != "no-store" {
				t.Errorf("without a public host: %s %v", minted.raw, minted.header)
			}
			page := e.do(http.MethodGet, "/idp/join/", "")
			if page.status != 200 || !strings.Contains(string(page.raw), "Connect a device to qits") || !strings.Contains(page.header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
				t.Errorf("the page: %d %v", page.status, page.header)
			}
			joined := e.do(http.MethodPost, "/idp/join/redeem", joinBody(token, joinKey))
			admExpect(t, "join", joined, http.StatusCreated)
			if joined.header.Get("Access-Control-Allow-Origin") != "" || joined.header.Get("Cache-Control") != "no-store" {
				t.Errorf("headers %v", joined.header)
			}

			b := authflowNewBrowser(t, e.Env)
			// The person is asked whether the device is theirs.
			shown := b.do(http.MethodPost, "/idp/api/auth/register-device", map[string]any{"token": token})
			authflowExpect(t, shown, http.StatusOK, "")
			if shown.str("name") != "pixel-8" || shown.str("joinedAt") == "" {
				t.Errorf("the device: %s", shown.Raw)
			}
			body := map[string]any{"username": "alice", "token": token, "keepDevice": true}
			if how == "passkey" {
				opts := b.do(http.MethodPost, "/idp/api/auth/register-options", body)
				authflowExpect(t, opts, http.StatusOK, "")
				body["attestation"] = authflowNewAuthenticator(t, e.Env, "none").registration(opts.str("challenge"))
			}
			authflowExpect(t, b.do(http.MethodPost, "/idp/api/auth/register", body), http.StatusOK, "")
			alice, found, err := e.Users.ByUsername(t.Context(), "alice")
			if d := e.Network.Devices(); err != nil || !found || len(d) != 1 || d[0].Owner != alice.UserID {
				t.Errorf("devices %+v, want one of %s", d, alice.UserID)
			}
			row := e.do(http.MethodGet, registerTokensDoor, "", admBearer(e.cliBearer(alice.UserID))).list()[0]
			if row["purpose"] != "INVITATION" || row["deviceName"] != "pixel-8" || row["joinedAt"] == nil || row["userId"] != alice.UserID.String() || row["username"] != "alice" {
				t.Errorf("the record %v", row)
			}
			var kept bool
			if err := e.Pool.QueryRow(t.Context(), "SELECT device_kept FROM idp_register_token WHERE joined_at IS NOT NULL").Scan(&kept); err != nil || !kept {
				t.Errorf("the yes is lost: %v", err)
			}
		})
	}
}

// Every way to register that does not say yes leaves the device behind: "no", nothing (the CLI), and both
// with a passkey. The device is shown to nobody but the holder of an open token.
func TestARegistrationWithoutAYesKeepsNoDevice(t *testing.T) {
	for _, how := range []string{"passkey", "password"} {
		for _, said := range []any{nil, false} {
			e := admStart(t)
			m, err := e.RegisterTokens.MintConnecting(t.Context(), "test", time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			admExpect(t, "join", e.do(http.MethodPost, "/idp/join/redeem", joinBody(m.Token, joinKey)), http.StatusCreated)
			b := authflowNewBrowser(t, e.Env)
			body := map[string]any{"username": "alice", "token": m.Token}
			if said != nil {
				body["keepDevice"] = said
			}
			if how == "passkey" {
				opts := b.do(http.MethodPost, "/idp/api/auth/register-options", body)
				body["attestation"] = authflowNewAuthenticator(t, e.Env, "none").registration(opts.str("challenge"))
			}
			authflowExpect(t, b.do(http.MethodPost, "/idp/api/auth/register", body), http.StatusOK, "")
			if _, err := e.Pool.Exec(t.Context(), "UPDATE idp_register_token SET consumed_at = consumed_at - interval '2 minutes'"); err != nil {
				t.Fatal(err)
			}
			(&connect.Sweeper{Tokens: e.RegisterTokens, Network: e.Network, Log: slog.New(slog.DiscardHandler)}).Sweep(t.Context())
			if d := e.Network.Devices(); len(d) != 1 || !d[0].Gone {
				t.Errorf("%s, said %v: %+v", how, said, d)
			}
			for _, token := range []string{m.Token, "guess", ""} {
				r := e.do(http.MethodPost, "/idp/api/auth/register-device", `{"token":"`+token+`"}`)
				if r.status != http.StatusUnauthorized || strings.Contains(string(r.raw), "pixel") {
					t.Errorf("the device of %q: %d %s", token, r.status, r.raw)
				}
			}
		}
	}
	e := admStart(t)
	m, err := e.RegisterTokens.MintConnecting(t.Context(), "test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if r := e.do(http.MethodPost, "/idp/api/auth/register-device", `{"token":"`+m.Token+`"}`); r.status != 200 || strings.TrimSpace(string(r.raw)) != "{}" {
		t.Errorf("without a device: %d %s", r.status, r.raw)
	}
}

func TestThePublicLink(t *testing.T) {
	env := testkit.Start(t, testkit.Options{PublicOrigin: "https://p.example.invalid", RegisterTokenMinters: []string{"test-broad"}})
	e := &admEnv{Env: env, t: t, sysID: "test-broad"}
	e.sysSecret = e.createServiceClient("test-broad")
	minted := e.do(http.MethodPost, registerTokensDoor, `{"connect":true}`, admAuth(e.sysBasic()))
	admExpect(t, "mint", minted, http.StatusCreated) // although nothing answers there
	token := minted.str("token")
	key, _, _ := strings.Cut(strings.TrimPrefix(token, domain.ConnectingTokenPrefix), "~")
	if minted.str("publicUrl") != "https://p.example.invalid/connect/?k="+key+"#t="+token || minted.obj()["publicOpen"] != false {
		t.Errorf("%s", minted.raw)
	}
}

func TestWhoMayMakeDeviceTokens(t *testing.T) {
	e := admStart(t)
	admin, _ := e.person("admin-", idpcrypto.RoleAdmin)
	alice, _ := e.person("alice-")
	bob, _ := e.person("bob-")
	of := func(id uuid.UUID) string { return `{"userId":"` + id.String() + `"}` }
	mint := func(body string, by admOpt) admResp { return e.do(http.MethodPost, deviceTokensDoor, body, by) }
	aliceBy, adminBy := admBearer(e.cliBearer(alice)), admBearer(e.cliBearer(admin))

	own := mint("", aliceBy)
	admExpect(t, "one's own", own, http.StatusCreated)
	if own.str("userId") != alice.String() || !strings.HasPrefix(own.str("token"), domain.ConnectingTokenPrefix) {
		t.Errorf("%s", own.raw)
	}
	admExpect(t, "one's own by name, in the browser", mint(of(alice), admSession(e.sessionOf(alice))), http.StatusCreated)
	admExpect(t, "an admin for somebody", mint(of(bob), adminBy), http.StatusCreated)
	admExpect(t, "a named client for somebody", mint(of(bob), admAuth(e.sysBasic())), http.StatusCreated)
	admExpect(t, "a named client for nobody", mint("", admAuth(e.sysBasic())), http.StatusBadRequest, "invalid_request")
	admExpect(t, "for a user who is not there", mint(of(uuid.New()), adminBy), http.StatusNotFound, "not_found")
	for _, body := range []string{`{"userId":"x"}`, `{"ttl":"0s"}`, `{"ttl":"169h"}`, `{`} {
		admExpect(t, body, mint(body, adminBy), http.StatusBadRequest, "invalid_request")
	}

	// Without qits:admin nobody learns whether a user exists.
	other, unknown := mint(of(bob), aliceBy), mint(of(uuid.New()), aliceBy)
	admExpect(t, "for somebody else", other, http.StatusForbidden, "access_denied")
	if string(other.raw) != string(unknown.raw) || unknown.status != other.status {
		t.Errorf("a user can be told from none: %s, %s", other.raw, unknown.raw)
	}

	// Only named clients: not another service, not its bearer, not an exchanged token.
	secret := e.createServiceClient("dev-qits-landing")
	exchanged := e.signed(alice.String(), []string{}, jwt.MapClaims{"credential_type": "cli", "act": map[string]string{"sub": "dev-qits-egress"}})
	refused := map[string]struct {
		by   admOpt
		want int
	}{
		"another service client":  {admAuth(admBasic("dev-qits-landing", secret)), http.StatusForbidden},
		"its bearer":              {admBearer(e.mustClientToken("dev-qits-landing", secret)), http.StatusForbidden},
		"the named one's bearer":  {admBearer(e.mustClientToken(e.sysID, e.sysSecret)), http.StatusForbidden},
		"an exchanged token":      {admBearer(exchanged), http.StatusForbidden},
		"nobody":                  {admHeader("X-None", "1"), http.StatusUnauthorized},
		"a client's wrong secret": {admAuth(admBasic(e.sysID, "wrong")), http.StatusUnauthorized},
	}
	for name, c := range refused {
		for method, path := range map[string]string{http.MethodPost: deviceTokensDoor, http.MethodGet: deviceTokensDoor, http.MethodDelete: deviceTokensDoor + "/" + own.str("id")} {
			if r := e.do(method, path, "", c.by); r.status != http.StatusUnauthorized && r.status != http.StatusForbidden || method == http.MethodPost && r.status != c.want {
				t.Errorf("%s, %s: %d %s, want %d", name, method, r.status, r.raw, c.want)
			}
		}
	}
	if n := len(e.do(http.MethodGet, registerTokensDoor, "", adminBy).list()); n != 4 {
		t.Errorf("%d tokens, want the 4 that were made", n)
	}
}

func TestAPersonSeesAndRevokesTheirOwnDeviceTokens(t *testing.T) {
	e := admStart(t)
	alice, _ := e.person("alice-")
	bob, _ := e.person("bob-")
	aliceBy, bobBy := admBearer(e.cliBearer(alice)), admBearer(e.cliBearer(bob))
	mine := e.do(http.MethodPost, deviceTokensDoor, "", aliceBy)
	admExpect(t, "mint", mine, http.StatusCreated)
	list := e.do(http.MethodGet, deviceTokensDoor, "", aliceBy)
	if rows := list.list(); len(rows) != 1 || rows[0]["id"] != mine.str("id") || rows[0]["purpose"] != "DEVICE" || strings.Contains(string(list.raw), mine.str("token")) {
		t.Errorf("list %s", list.raw)
	}
	if rows := e.do(http.MethodGet, deviceTokensDoor, "", bobBy); string(rows.raw) != "[]" && len(rows.list()) != 0 {
		t.Errorf("bob sees %s", rows.raw)
	}
	path := deviceTokensDoor + "/" + mine.str("id")
	theirs, none := e.do(http.MethodDelete, path, "", bobBy), e.do(http.MethodDelete, deviceTokensDoor+"/"+uuid.NewString(), "", bobBy)
	admExpect(t, "somebody else's", theirs, http.StatusNotFound, "not_found")
	if string(theirs.raw) != string(none.raw) {
		t.Errorf("%s and %s differ", theirs.raw, none.raw)
	}
	admExpect(t, "one's own", e.do(http.MethodDelete, path, "", aliceBy), http.StatusNoContent)
	admExpect(t, "again", e.do(http.MethodDelete, path, "", aliceBy), http.StatusConflict, "conflict")
	admExpect(t, "a join with it", e.do(http.MethodPost, "/idp/join/redeem", joinBody(mine.str("token"), joinKey)), http.StatusForbidden)
	// An operator still has no way into the list of all tokens.
	admExpect(t, "the list of all", e.do(http.MethodGet, registerTokensDoor, "", aliceBy), http.StatusForbidden)
}

func TestTheSixthDeviceTokenReplacesTheOldestUnusedOne(t *testing.T) {
	e := admStart(t)
	alice, _ := e.person("alice-")
	by := admBearer(e.cliBearer(alice))
	var ids []string
	for range domain.MaxOpenDeviceTokens + 1 {
		r := e.do(http.MethodPost, deviceTokensDoor, "", by)
		admExpect(t, "mint", r, http.StatusCreated)
		ids = append(ids, r.str("id"))
	}
	admExpect(t, "the first is revoked already", e.do(http.MethodDelete, deviceTokensDoor+"/"+ids[0], "", by), http.StatusConflict, "conflict")
	admExpect(t, "the second is open", e.do(http.MethodDelete, deviceTokensDoor+"/"+ids[1], "", by), http.StatusNoContent)
	// Devices use all of them: nothing can be replaced.
	admExpect(t, "mint", e.do(http.MethodPost, deviceTokensDoor, "", by), http.StatusCreated)
	if _, err := e.Pool.Exec(t.Context(), "UPDATE idp_register_token SET device_key = id::text, device_name = 'd', bound_at = now() WHERE user_id = $1 AND purpose = 'DEVICE'", alice); err != nil {
		t.Fatal(err)
	}
	r := e.do(http.MethodPost, deviceTokensDoor, "", by)
	admExpect(t, "one too many", r, http.StatusConflict, "conflict")
	if !strings.Contains(string(r.raw), "5 open device tokens") {
		t.Errorf("%s", r.raw)
	}
}

// Everything but the tokens that connect works without the signing key.
func TestWithoutTheSigningKey(t *testing.T) {
	e, log := failedReadStart(t)
	if _, err := e.Pool.Exec(t.Context(), "DROP TABLE idp_download_signing_key"); err != nil {
		t.Fatal(err)
	}
	admin, _ := e.person("admin-", idpcrypto.RoleAdmin)
	by := admBearer(e.cliBearer(admin))
	admExpect(t, "an invitation", e.do(http.MethodPost, registerTokensDoor, "", by), http.StatusCreated)
	log.take()
	admExpect(t, "one that connects", e.do(http.MethodPost, registerTokensDoor, `{"connect":true}`, by), http.StatusServiceUnavailable, "temporarily_unavailable")
	if line := log.take(); !strings.Contains(line, "idp_download_signing_key") {
		t.Errorf("the cause is not logged: %q", line)
	}
	admExpect(t, "a device token", e.do(http.MethodPost, deviceTokensDoor, "", by), http.StatusServiceUnavailable, "temporarily_unavailable")
	authflowPasswordAccount(t, e.Env)
	admExpect(t, "readiness", e.do(http.MethodGet, "/idp/q/health/ready", ""), http.StatusOK)
}

// People sign in as always while network-access hangs and every join waits for it.
func TestSignInWhileNetworkAccessHangs(t *testing.T) {
	e := admStart(t)
	username, password, _ := authflowPasswordAccount(t, e.Env)
	leave, inside := make(chan struct{}), make(chan struct{})
	e.Network.Fail(func(connect.Device) error { inside <- struct{}{}; <-leave; return errors.New("no route") })
	done := make(chan int)
	for range 4 {
		m, err := e.RegisterTokens.MintConnecting(t.Context(), "test", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			res, err := http.Post(e.URL+"/idp/join/redeem", "application/json", strings.NewReader(joinBody(m.Token, joinKey)))
			if err != nil {
				done <- 0
				return
			}
			res.Body.Close()
			done <- res.StatusCode
		}()
		<-inside
	}
	admExpect(t, "a fifth join", e.do(http.MethodPost, "/idp/join/redeem", "{}"), http.StatusServiceUnavailable)
	login := authflowNewBrowser(t, e.Env).do(http.MethodPost, "/idp/api/auth/login", map[string]any{"username": username, "password": password})
	authflowExpect(t, login, http.StatusOK, "")
	admExpect(t, "readiness", e.do(http.MethodGet, "/idp/q/health/ready", ""), http.StatusOK)
	close(leave)
	for range 4 {
		if status := <-done; status != http.StatusServiceUnavailable {
			t.Errorf("a join: %d, want 503", status)
		}
	}
}

type stubDownloads struct {
	apkBytes    []byte
	apkManifest connect.APKManifest
	cliBytes    []byte
	cliInfo     []connect.CLIDownloadInfo
	err         error
}

func (s stubDownloads) OpenAPK(_ context.Context, _ string, opts connect.RangeOptions) (connect.Download, error) {
	if s.err != nil {
		return connect.Download{}, s.err
	}
	etag := s.apkManifest.ETag
	sha := s.apkManifest.SHA256
	if opts.Range == "bytes=999999-" {
		return connect.Download{
			StatusCode:   http.StatusRequestedRangeNotSatisfiable,
			ContentRange: "bytes */" + strconv.Itoa(len(s.apkBytes)),
			AcceptRanges: "bytes",
			ETag:         etag,
			SHA256:       sha,
			Filename:     "qits-landing-kotlinapp.apk",
		}, nil
	}
	if opts.Range == "bytes=0-3" && (opts.IfRange == "" || opts.IfRange == etag) && len(s.apkBytes) >= 4 {
		return connect.Download{
			Body:          io.NopCloser(bytes.NewReader(s.apkBytes[:4])),
			StatusCode:    http.StatusPartialContent,
			ContentType:   "application/vnd.android.package-archive",
			ContentLength: 4,
			ContentRange:  "bytes 0-3/" + strconv.Itoa(len(s.apkBytes)),
			AcceptRanges:  "bytes",
			ETag:          etag,
			SHA256:        sha,
			Filename:      "qits-landing-kotlinapp.apk",
		}, nil
	}
	return connect.Download{
		Body:          io.NopCloser(bytes.NewReader(s.apkBytes)),
		StatusCode:    http.StatusOK,
		ContentType:   "application/vnd.android.package-archive",
		ContentLength: int64(len(s.apkBytes)),
		AcceptRanges:  "bytes",
		ETag:          etag,
		SHA256:        sha,
		Filename:      "qits-landing-kotlinapp.apk",
	}, nil
}

func (s stubDownloads) APKManifest(_ context.Context) (connect.APKManifest, error) {
	if s.err != nil {
		return connect.APKManifest{}, s.err
	}
	return s.apkManifest, nil
}

func (s stubDownloads) OpenCLI(_ context.Context, _ string, v connect.CLIVariant) (connect.Download, error) {
	if s.err != nil {
		return connect.Download{}, s.err
	}
	return connect.Download{
		Body:          io.NopCloser(bytes.NewReader(s.cliBytes)),
		ContentType:   "application/octet-stream",
		ContentLength: int64(len(s.cliBytes)),
		Filename:      v.Filename,
	}, nil
}

func (s stubDownloads) CLIInfo(_ context.Context) []connect.CLIDownloadInfo {
	return s.cliInfo
}

// Private /idp/join/ downloads and CLI SHA-256 on invitation & device-token mint responses (qits-6004).
func TestPrivateDownloadsAndCLISha256OnMint(t *testing.T) {
	const sha = "a5d7dd70867a55a0ff5a50214d5688e5598b07268b2597a651dc7b1de1ba371e"
	dl := stubDownloads{
		apkBytes: []byte("apk-content"),
		apkManifest: connect.APKManifest{
			Version:     "2027.101.175136",
			Size:        11,
			SHA256:      sha,
			ETag:        `"` + sha + `"`,
			SegmentSize: 10485760,
			Segments:    []connect.APKSegment{{Index: 0, Offset: 0, Length: 11, SHA256: sha}},
		},
		cliBytes: []byte("cli-content"),
		cliInfo:  []connect.CLIDownloadInfo{{Platform: "linux-amd64", Version: "2026.1230.1", SHA256: sha}},
	}
	e := &admEnv{Env: testkit.Start(t, testkit.Options{Downloads: dl}), t: t}
	admin, _ := e.person("admin-", idpcrypto.RoleAdmin)
	by := admBearer(e.cliBearer(admin))

	// Private download routes work without any ingress key
	for path, wantBody := range map[string]string{
		"/idp/join/apk":             "apk-content",
		"/idp/join/cli":             "cli-content",
		"/idp/join/cli/linux-amd64": "cli-content",
	} {
		res := e.do(http.MethodGet, path, "")
		if res.status != http.StatusOK || string(res.raw) != wantBody {
			t.Errorf("GET %s: status %d body %q, want 200 %q", path, res.status, string(res.raw), wantBody)
		}
		if res.header.Get("Cache-Control") != "no-store" || res.header.Get("Referrer-Policy") != "no-referrer" || res.header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("GET %s headers: %v", path, res.header)
		}
	}
	// Private /idp/join/apk/manifest and ranged /idp/join/apk
	manifestRes := e.do(http.MethodGet, "/idp/join/apk/manifest", "")
	if manifestRes.status != http.StatusOK || manifestRes.header.Get("Content-Type") != "application/json" {
		t.Fatalf("GET /idp/join/apk/manifest: %d %s", manifestRes.status, string(manifestRes.raw))
	}
	var gotManifest connect.APKManifest
	if err := json.Unmarshal(manifestRes.raw, &gotManifest); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	if gotManifest.Version != "2027.101.175136" || gotManifest.Size != 11 || gotManifest.ETag != `"`+sha+`"` || len(gotManifest.Segments) != 1 {
		t.Errorf("private manifest = %+v", gotManifest)
	}
	ranged := e.do(http.MethodGet, "/idp/join/apk", "", admHeader("Range", "bytes=0-3"), admHeader("If-Range", `"`+sha+`"`))
	if ranged.status != http.StatusPartialContent || string(ranged.raw) != "apk-" ||
		ranged.header.Get("Content-Range") != "bytes 0-3/11" ||
		ranged.header.Get("Accept-Ranges") != "bytes" ||
		ranged.header.Get("ETag") != `"`+sha+`"` ||
		ranged.header.Get("X-Checksum-Sha256") != sha {
		t.Errorf("ranged /idp/join/apk: %d body=%q headers=%v", ranged.status, string(ranged.raw), ranged.header)
	}
	ranged416 := e.do(http.MethodGet, "/idp/join/apk", "", admHeader("Range", "bytes=999999-"))
	if ranged416.status != http.StatusRequestedRangeNotSatisfiable || ranged416.header.Get("Content-Range") != "bytes */11" || len(ranged416.raw) != 0 {
		t.Errorf("416 /idp/join/apk: %d body=%q headers=%v", ranged416.status, string(ranged416.raw), ranged416.header)
	}
	if res := e.do(http.MethodGet, "/idp/join/cli/unknown", ""); res.status != http.StatusNotFound {
		t.Errorf("GET /idp/join/cli/unknown: %d, want 404", res.status)
	}

	// MintResponse (connect: true) and DeviceToken include cliDownloads
	for _, tc := range []struct {
		name, path, body string
	}{
		{"connecting invitation", registerTokensDoor, `{"connect":true}`},
		{"device token", deviceTokensDoor, ""},
	} {
		res := e.do(http.MethodPost, tc.path, tc.body, by)
		admExpect(t, tc.name, res, http.StatusCreated)
		var parsed struct {
			CLIDownloads []struct {
				Platform string `json:"platform"`
				Version  string `json:"version"`
				SHA256   string `json:"sha256"`
			} `json:"cliDownloads"`
		}
		if err := json.Unmarshal(res.raw, &parsed); err != nil {
			t.Fatalf("%s: unmarshal: %v", tc.name, err)
		}
		if len(parsed.CLIDownloads) != 1 || parsed.CLIDownloads[0].Platform != "linux-amd64" || parsed.CLIDownloads[0].Version != "2026.1230.1" || parsed.CLIDownloads[0].SHA256 != sha {
			t.Errorf("%s: cliDownloads = %+v", tc.name, parsed.CLIDownloads)
		}
	}

	// When qits-artifacts is unavailable, minting still succeeds and omits cliDownloads
	eDown := &admEnv{Env: testkit.Start(t, testkit.Options{Downloads: stubDownloads{err: connect.ErrArtifactsUnavailable}}), t: t}
	adminDown, _ := eDown.person("admin-", idpcrypto.RoleAdmin)
	byDown := admBearer(eDown.cliBearer(adminDown))
	res := eDown.do(http.MethodPost, registerTokensDoor, `{"connect":true}`, byDown)
	admExpect(t, "connecting invitation without artifacts", res, http.StatusCreated)
	if _, has := res.obj()["cliDownloads"]; has {
		t.Errorf("cliDownloads should be omitted when unavailable: %s", string(res.raw))
	}
}
