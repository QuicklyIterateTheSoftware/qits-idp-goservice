package httpapi_test

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

const (
	admNewDevice = "__Host-qits-device"
	admOldDevice = "qits-device"
	admOldClear  = "qits-device=; Path=/idp/api/auth; Max-Age=0; HttpOnly; SameSite=Lax; Secure"
	admDoorPage  = "https://qits.wohlben.eu"
)

func admCookieLines(r admResp, prefix string) []string {
	var out []string
	for _, l := range r.header.Values("Set-Cookie") {
		if strings.HasPrefix(l, prefix) {
			out = append(out, l)
		}
	}
	return out
}

// DeviceCookieTest, on a public install (QITS_DOMAIN=wohlben.eu) behind TLS.
func TestAdmDeviceCookieOnAPublicInstall(t *testing.T) {
	env := testkit.Start(t, testkit.Options{RegisterTokenMinters: []string{"test-broad"}, Domain: "wohlben.eu"})
	e := &admEnv{Env: env, t: t, sysID: "test-broad"}
	e.sysSecret = e.createServiceClient("test-broad")
	ctx := context.Background()

	remembered := func() string {
		t.Helper()
		id, _ := e.person("device-")
		acct, _, _ := e.Users.ByID(ctx, id)
		rem, err := e.Devices.Remember(ctx, acct, "Browser/1")
		if err != nil {
			t.Fatal(err)
		}
		return rem.Secret
	}
	resume := func(cookie string) admResp {
		return e.do(http.MethodPost, "/idp/api/auth/resume", "",
			admHeader("X-Forwarded-Proto", "https"), admHeader("Origin", admDoorPage), admHeader("Cookie", cookie))
	}

	// aRememberedBrowserGetsAHostOnlyPrefixedCookie: the rotated secret comes back host-only.
	victim := remembered()
	r := resume(admNewDevice + "=" + victim)
	admExpect(t, "resume", r, http.StatusNoContent)
	dev := admCookieLines(r, admNewDevice+"=")
	if len(dev) != 1 || !regexp.MustCompile(`^__Host-qits-device=[^;]+; Path=/; Max-Age=\d+; HttpOnly; SameSite=Lax; Secure$`).MatchString(dev[0]) {
		t.Fatalf("device cookie lines = %v", dev)
	}
	sess := admCookieLines(r, "qits-session=")
	if len(sess) != 2 || sess[0] != "qits-session=; Path=/; Domain=wohlben.eu; Max-Age=0; HttpOnly; SameSite=Lax; Secure" ||
		!regexp.MustCompile(`^qits-session=[^;]+; Path=/; Domain=qits\.wohlben\.eu; Max-Age=43200; HttpOnly; SameSite=Lax; Secure$`).MatchString(sess[1]) {
		t.Fatalf("session cookie lines = %v", sess)
	}
	rotated := strings.TrimPrefix(strings.SplitN(dev[0], ";", 2)[0], admNewDevice+"=")

	// aPlantedSecondDeviceCookieIsNoDeviceAndClearsNothing
	attacker := remembered()
	for _, header := range []string{
		admNewDevice + "=" + attacker + "; " + admNewDevice + "=" + rotated,
		admNewDevice + "=" + rotated + "; " + admNewDevice + "=" + attacker,
		admNewDevice + "=" + rotated + "; x=1," + admNewDevice + "=" + attacker,
		admNewDevice + "=" + rotated + ", " + admNewDevice + "=" + attacker,
		admNewDevice + "=" + rotated + "; __HOST-QITS-DEVICE=" + attacker,
	} {
		r := resume(header)
		admExpect(t, header, r, http.StatusUnauthorized)
		if len(admCookieLines(r, "qits-session=")) != 0 || len(admCookieLines(r, admNewDevice+"=")) != 0 {
			t.Errorf("%s: a planted duplicate set or cleared cookies: %v", header, r.header.Values("Set-Cookie"))
		}
	}
	admExpect(t, "the victim's device still works", resume(admNewDevice+"="+rotated), http.StatusNoContent)

	// theOldNameIsNeverReadAndClearedOnSight
	other := remembered()
	old := resume(admOldDevice + "=" + attacker)
	admExpect(t, "old name", old, http.StatusUnauthorized)
	if len(admCookieLines(old, "qits-session=")) != 0 || !admContains(admCookieLines(old, admOldDevice+"="), admOldClear) {
		t.Errorf("old name cookies = %v", old.header.Values("Set-Cookie"))
	}
	// A missing device cookie is cleared (host-only, Max-Age=0).
	if cleared := admCookieLines(old, admNewDevice+"="); len(cleared) != 1 || cleared[0] != admNewDevice+"=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure" {
		t.Errorf("missing device cookie not cleared: %v", cleared)
	}
	both := resume(admOldDevice + "=" + attacker + "; " + admNewDevice + "=" + other)
	admExpect(t, "old beside new", both, http.StatusNoContent)
	if !admContains(admCookieLines(both, admOldDevice+"="), admOldClear) {
		t.Errorf("old name not cleared beside the new: %v", both.header.Values("Set-Cookie"))
	}
	// An unknown secret is refused and cleared.
	unknown := resume(admNewDevice + "=not-a-secret")
	admExpect(t, "unknown secret", unknown, http.StatusUnauthorized)
	if len(admCookieLines(unknown, admNewDevice+"=;")) != 1 {
		t.Errorf("unknown secret not cleared: %v", unknown.header.Values("Set-Cookie"))
	}

	// aWriteWithEitherDeviceCookieNeedsAPlatformPage
	for _, cookie := range []string{admNewDevice + "=x", admOldDevice + "=x", "QITS-DEVICE=x"} {
		r := e.do(http.MethodPost, "/idp/api/register-tokens", "", admHeader("Origin", "https://public.qits.wohlben.eu"),
			admHeader("Cookie", cookie), admAuth(e.sysBasic()))
		admExpect(t, "public page write with "+cookie, r, http.StatusForbidden, "access_denied")
		r = e.do(http.MethodPost, "/idp/api/register-tokens", "", admHeader("Referer", "https://ci.qits.wohlben.eu/page"),
			admHeader("Cookie", cookie), admAuth(e.sysBasic()))
		admExpect(t, "platform page (by Referer) write with "+cookie, r, http.StatusCreated)
	}

	// theBuiltInWebAuthnRoutesAreGone
	for _, path := range []string{"/idp/q/webauthn/login-options-challenge", "/idp/q/webauthn/logout", "/idp/q/webauthn", "/.well-known/webauthn"} {
		for _, m := range []string{http.MethodGet, http.MethodPost} {
			r := e.do(m, path, `{"name":"x"}`, admHeader("Origin", admDoorPage))
			if r.status != http.StatusNotFound || len(r.header.Values("Set-Cookie")) != 0 {
				t.Errorf("%s %s: status %d, Set-Cookie %v", m, path, r.status, r.header.Values("Set-Cookie"))
			}
		}
	}
}
