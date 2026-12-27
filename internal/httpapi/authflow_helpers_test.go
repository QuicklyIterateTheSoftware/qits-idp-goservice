package httpapi_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

// authflowAuthenticator is a software WebAuthn authenticator holding a real
// P-256 key: it produces genuine ES256 attestations ("none" or "packed"
// self-attestation) and assertions, the way quarkus-test-security-webauthn's
// WebAuthnHardware did for the Java suite. Every assertion advances its
// signature counter, as a real authenticator's does.
type authflowAuthenticator struct {
	t       *testing.T
	key     *ecdsa.PrivateKey
	credID  []byte
	counter uint32
	rpID    string
	origin  string
	format  string // "none" or "packed"
}

func authflowNewAuthenticator(t *testing.T, env *testkit.Env, format string) *authflowAuthenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate authenticator key: %v", err)
	}
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	return &authflowAuthenticator{
		t:      t,
		key:    key,
		credID: id,
		rpID:   env.WebAuthn.RPID,
		origin: env.WebAuthn.Origin,
		format: format,
	}
}

func (a *authflowAuthenticator) credentialID() string {
	return base64.RawURLEncoding.EncodeToString(a.credID)
}

func authflowPad32(b []byte) []byte {
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

func (a *authflowAuthenticator) authData(flags byte, attested bool) []byte {
	rpHash := sha256.Sum256([]byte(a.rpID))
	var ad []byte
	ad = append(ad, rpHash[:]...)
	ad = append(ad, flags)
	var cnt [4]byte
	binary.BigEndian.PutUint32(cnt[:], a.counter)
	ad = append(ad, cnt[:]...)
	if attested {
		ad = append(ad, make([]byte, 16)...) // AAGUID
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(a.credID)))
		ad = append(ad, l[:]...)
		ad = append(ad, a.credID...)
		cose, err := cbor.Marshal(map[int64]any{
			1:  int64(2),
			3:  int64(-7),
			-1: int64(1),
			-2: authflowPad32(a.key.PublicKey.X.Bytes()),
			-3: authflowPad32(a.key.PublicKey.Y.Bytes()),
		})
		if err != nil {
			a.t.Fatalf("marshal COSE key: %v", err)
		}
		ad = append(ad, cose...)
	}
	return ad
}

func (a *authflowAuthenticator) sign(msg []byte) []byte {
	digest := sha256.Sum256(msg)
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		a.t.Fatalf("sign: %v", err)
	}
	return sig
}

func (a *authflowAuthenticator) clientData(typ, challenge string) []byte {
	cd, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": a.origin, "crossOrigin": false})
	return cd
}

// registration is what navigator.credentials.create() would resolve to.
func (a *authflowAuthenticator) registration(challenge string) json.RawMessage {
	cd := a.clientData("webauthn.create", challenge)
	ad := a.authData(0x45, true) // UP | UV | AT
	attStmt := map[string]any{}
	if a.format == "packed" {
		cdHash := sha256.Sum256(cd)
		attStmt = map[string]any{"alg": int64(-7), "sig": a.sign(append(append([]byte(nil), ad...), cdHash[:]...))}
	}
	obj, err := cbor.Marshal(map[string]any{"fmt": a.format, "attStmt": attStmt, "authData": ad})
	if err != nil {
		a.t.Fatalf("marshal attestation object: %v", err)
	}
	raw, _ := json.Marshal(map[string]any{
		"id":    a.credentialID(),
		"rawId": a.credentialID(),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cd),
			"attestationObject": base64.RawURLEncoding.EncodeToString(obj),
		},
	})
	return raw
}

// assertion is what navigator.credentials.get() would resolve to.
func (a *authflowAuthenticator) assertion(challenge string) json.RawMessage {
	a.counter++
	cd := a.clientData("webauthn.get", challenge)
	ad := a.authData(0x05, false) // UP | UV
	cdHash := sha256.Sum256(cd)
	sig := a.sign(append(append([]byte(nil), ad...), cdHash[:]...))
	raw, _ := json.Marshal(map[string]any{
		"id":    a.credentialID(),
		"rawId": a.credentialID(),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cd),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(ad),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
		},
	})
	return raw
}

// authflowResp is one HTTP answer, read fully.
type authflowResp struct {
	Status int
	Header http.Header
	Raw    []byte
	JSON   map[string]any
}

func (r authflowResp) str(key string) string {
	s, _ := r.JSON[key].(string)
	return s
}

// setCookie answers the Set-Cookie line for name, or "".
func (r authflowResp) setCookie(name string) string {
	for _, line := range r.Header.Values("Set-Cookie") {
		if strings.HasPrefix(line, name+"=") {
			return line
		}
	}
	return ""
}

// setCookies answers every Set-Cookie line for name, in order.
func (r authflowResp) setCookies(name string) []string {
	var out []string
	for _, line := range r.Header.Values("Set-Cookie") {
		if strings.HasPrefix(line, name+"=") {
			out = append(out, line)
		}
	}
	return out
}

// cookieValue answers the value a Set-Cookie line for name carries, or "".
func (r authflowResp) cookieValue(name string) string {
	line := r.setCookie(name)
	if line == "" {
		return ""
	}
	v, _, _ := strings.Cut(strings.TrimPrefix(line, name+"="), ";")
	return v
}

var authflowHTTP = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// authflowBrowser keeps cookies across calls the way a browser would (ignoring
// paths) and sends the canonical page Origin on every request by default.
type authflowBrowser struct {
	t       *testing.T
	env     *testkit.Env
	cookies map[string]string
	origin  string
	headers map[string]string
}

func authflowNewBrowser(t *testing.T, env *testkit.Env) *authflowBrowser {
	return &authflowBrowser{t: t, env: env, cookies: map[string]string{}, origin: env.Cfg.CanonicalOrigin(), headers: map[string]string{}}
}

func (b *authflowBrowser) cookieHeader() string {
	parts := make([]string, 0, len(b.cookies))
	for k, v := range b.cookies {
		parts = append(parts, k+"="+v)
	}
	return strings.Join(parts, "; ")
}

func (b *authflowBrowser) do(method, path string, body any) authflowResp {
	b.t.Helper()
	var rd io.Reader
	contentType := ""
	switch v := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(v)
		contentType = "application/json"
	case url.Values:
		rd = strings.NewReader(v.Encode())
		contentType = "application/x-www-form-urlencoded"
	default:
		raw, _ := json.Marshal(v)
		rd = strings.NewReader(string(raw))
		contentType = "application/json"
	}
	req, err := http.NewRequest(method, b.env.URL+path, rd)
	if err != nil {
		b.t.Fatalf("build %s %s: %v", method, path, err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if b.origin != "" {
		req.Header.Set("Origin", b.origin)
	}
	if len(b.cookies) > 0 {
		req.Header.Set("Cookie", b.cookieHeader())
	}
	for k, v := range b.headers {
		req.Header.Set(k, v)
	}
	resp := authflowSend(b.t, req)
	for _, line := range resp.Header.Values("Set-Cookie") {
		nv, attrs, _ := strings.Cut(line, ";")
		name, val, _ := strings.Cut(nv, "=")
		if val == "" || strings.Contains(attrs, "Max-Age=0") {
			delete(b.cookies, name)
		} else {
			b.cookies[name] = val
		}
	}
	return resp
}

func authflowSend(t *testing.T, req *http.Request) authflowResp {
	t.Helper()
	resp, err := authflowHTTP.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := authflowResp{Status: resp.StatusCode, Header: resp.Header, Raw: raw}
	_ = json.Unmarshal(raw, &out.JSON)
	return out
}

// authflowCall sends one request with explicit headers and no cookie jar.
func authflowCall(t *testing.T, env *testkit.Env, method, path string, headers map[string]string, body string) authflowResp {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, env.URL+path, rd)
	if err != nil {
		t.Fatalf("build %s %s: %v", method, path, err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return authflowSend(t, req)
}

func authflowExpect(t *testing.T, r authflowResp, status int, errCode string) {
	t.Helper()
	if r.Status != status {
		t.Fatalf("status = %d, want %d; body = %s", r.Status, status, r.Raw)
	}
	if errCode != "" && r.str("error") != errCode {
		t.Fatalf("error = %q, want %q; body = %s", r.str("error"), errCode, r.Raw)
	}
}

func authflowMint(t *testing.T, env *testkit.Env) string {
	t.Helper()
	m, err := env.RegisterTokens.Mint(context.Background(), "test-edge", domain.RegisterTokenTTL)
	if err != nil {
		t.Fatalf("mint register token: %v", err)
	}
	return m.Token
}

func authflowUsername(prefix string) string {
	return prefix + "-" + authflowRandHex(4)
}

func authflowRandHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 0, 2*n)
	for _, c := range b {
		out = append(out, hexdigits[c>>4], hexdigits[c&0xf])
	}
	return string(out)
}

// authflowRegisterPasskey runs the full register-options/register ceremony
// with a register token and answers the browser (signed in) and the response.
func authflowRegisterPasskey(t *testing.T, env *testkit.Env, a *authflowAuthenticator, username string) (*authflowBrowser, authflowResp) {
	t.Helper()
	b := authflowNewBrowser(t, env)
	token := authflowMint(t, env)
	opts := b.do(http.MethodPost, "/idp/api/auth/register-options", map[string]any{"username": username, "token": token})
	authflowExpect(t, opts, http.StatusOK, "")
	reg := b.do(http.MethodPost, "/idp/api/auth/register", map[string]any{
		"username":    username,
		"token":       token,
		"attestation": a.registration(opts.str("challenge")),
	})
	authflowExpect(t, reg, http.StatusOK, "")
	return b, reg
}

// authflowPasskeyLogin runs login-options/login in a fresh browser.
func authflowPasskeyLogin(t *testing.T, env *testkit.Env, a *authflowAuthenticator, username string) (*authflowBrowser, authflowResp) {
	t.Helper()
	b := authflowNewBrowser(t, env)
	opts := b.do(http.MethodPost, "/idp/api/auth/login-options", map[string]any{"username": username})
	authflowExpect(t, opts, http.StatusOK, "")
	return b, b.do(http.MethodPost, "/idp/api/auth/login", map[string]any{
		"username":  username,
		"assertion": a.assertion(opts.str("challenge")),
	})
}

// authflowPasswordAccount registers an account with an idp-set password and
// answers its username, password and a signed-in browser.
func authflowPasswordAccount(t *testing.T, env *testkit.Env) (string, string, *authflowBrowser) {
	t.Helper()
	b := authflowNewBrowser(t, env)
	username := authflowUsername("pw")
	r := b.do(http.MethodPost, "/idp/api/auth/register", map[string]any{"username": username, "token": authflowMint(t, env)})
	authflowExpect(t, r, http.StatusOK, "")
	pw := r.str("password")
	if pw == "" {
		t.Fatalf("password registration answered no password: %s", r.Raw)
	}
	return username, pw, b
}

func authflowDecode(t *testing.T, raw []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
}

func authflowChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
