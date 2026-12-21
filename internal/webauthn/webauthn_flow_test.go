package webauthn

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

const (
	flowRPID   = "localhost"
	flowOrigin = "http://localhost:8080"
)

func flowService(t *testing.T) *Service {
	t.Helper()
	s, err := New(flowRPID, "qits platform", flowOrigin, "", "flow-secret")
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	return s
}

// flowKey is a software authenticator key for one COSE algorithm.
type flowKey struct {
	alg    int64
	signer crypto.Signer
	cose   map[int64]any
}

func flowPad(b []byte, n int) []byte {
	out := make([]byte, n)
	copy(out[n-len(b):], b)
	return out
}

func flowNewKey(t *testing.T, alg int64) flowKey {
	t.Helper()
	switch alg {
	case COSEAlgES256, COSEAlgES384, COSEAlgES512:
		curve, crv, size := elliptic.P256(), int64(1), 32
		if alg == COSEAlgES384 {
			curve, crv, size = elliptic.P384(), 2, 48
		} else if alg == COSEAlgES512 {
			curve, crv, size = elliptic.P521(), 3, 66
		}
		k, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return flowKey{alg: alg, signer: k, cose: map[int64]any{1: int64(2), 3: alg, -1: crv, -2: flowPad(k.X.Bytes(), size), -3: flowPad(k.Y.Bytes(), size)}}
	case COSEAlgRS256:
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		return flowKey{alg: alg, signer: k, cose: map[int64]any{1: int64(3), 3: alg, -1: k.N.Bytes(), -2: []byte{1, 0, 1}}}
	case COSEAlgEdDSA:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return flowKey{alg: alg, signer: priv, cose: map[int64]any{1: int64(1), 3: alg, -1: int64(6), -2: []byte(pub)}}
	}
	t.Fatalf("unsupported alg %d", alg)
	return flowKey{}
}

func (k flowKey) sign(t *testing.T, msg []byte) []byte {
	t.Helper()
	var (
		digest []byte
		opts   crypto.SignerOpts
	)
	switch k.alg {
	case COSEAlgES256, COSEAlgRS256:
		h := sha256.Sum256(msg)
		digest, opts = h[:], crypto.SHA256
	case COSEAlgES384:
		h := sha512.Sum384(msg)
		digest, opts = h[:], crypto.SHA384
	case COSEAlgES512:
		h := sha512.Sum512(msg)
		digest, opts = h[:], crypto.SHA512
	case COSEAlgEdDSA:
		digest, opts = msg, crypto.Hash(0)
	}
	sig, err := k.signer.Sign(rand.Reader, digest, opts)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return sig
}

// flowAttestation describes one attestation to build; zero values are the valid choice.
type flowAttestation struct {
	challenge  string
	typ        string // clientData type
	origin     string
	cross      bool
	rpID       string
	flags      byte
	credID     []byte
	cose       any // raw COSE key (map or []byte); nil uses the key's own
	idOverride string
	credType   string
}

func flowB64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func flowAttest(t *testing.T, k flowKey, a flowAttestation) json.RawMessage {
	t.Helper()
	if a.typ == "" {
		a.typ = "webauthn.create"
	}
	if a.origin == "" {
		a.origin = flowOrigin
	}
	if a.rpID == "" {
		a.rpID = flowRPID
	}
	if a.flags == 0 {
		a.flags = 0x45
	}
	if a.credID == nil {
		a.credID = []byte("credential-0123456789")
	}
	cd, _ := json.Marshal(map[string]any{"type": a.typ, "challenge": a.challenge, "origin": a.origin, "crossOrigin": a.cross})
	rp := sha256.Sum256([]byte(a.rpID))
	ad := append([]byte(nil), rp[:]...)
	ad = append(ad, a.flags, 0, 0, 0, 0)
	ad = append(ad, make([]byte, 16)...)
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(a.credID)))
	ad = append(ad, l[:]...)
	ad = append(ad, a.credID...)
	var coseBytes []byte
	switch c := a.cose.(type) {
	case nil:
		coseBytes, _ = cbor.Marshal(k.cose)
	case []byte:
		coseBytes = c
	default:
		coseBytes, _ = cbor.Marshal(c)
	}
	ad = append(ad, coseBytes...)
	obj, _ := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": ad})
	id := flowB64(a.credID)
	if a.idOverride != "" {
		id = a.idOverride
	}
	if a.credType == "" {
		a.credType = "public-key"
	}
	raw, _ := json.Marshal(map[string]any{
		"id": id, "rawId": id, "type": a.credType,
		"response": map[string]any{"clientDataJSON": flowB64(cd), "attestationObject": flowB64(obj)},
	})
	return raw
}

type flowAssert struct {
	challenge string
	typ       string
	origin    string
	rpID      string
	flags     byte
	counter   uint32
	id, rawID string
	credType  string
	badSig    bool
}

func flowAssertion(t *testing.T, k flowKey, a flowAssert) json.RawMessage {
	t.Helper()
	if a.typ == "" {
		a.typ = "webauthn.get"
	}
	if a.origin == "" {
		a.origin = flowOrigin
	}
	if a.rpID == "" {
		a.rpID = flowRPID
	}
	if a.flags == 0 {
		a.flags = 0x05
	}
	if a.credType == "" {
		a.credType = "public-key"
	}
	cd, _ := json.Marshal(map[string]any{"type": a.typ, "challenge": a.challenge, "origin": a.origin})
	rp := sha256.Sum256([]byte(a.rpID))
	ad := append([]byte(nil), rp[:]...)
	var c [4]byte
	binary.BigEndian.PutUint32(c[:], a.counter)
	ad = append(ad, a.flags)
	ad = append(ad, c[:]...)
	h := sha256.Sum256(cd)
	sig := k.sign(t, append(append([]byte(nil), ad...), h[:]...))
	if a.badSig {
		sig = k.sign(t, []byte("something else"))
	}
	raw, _ := json.Marshal(map[string]any{
		"id": a.id, "rawId": a.rawID, "type": a.credType,
		"response": map[string]any{"clientDataJSON": flowB64(cd), "authenticatorData": flowB64(ad), "signature": flowB64(sig)},
	})
	return raw
}

// Every supported COSE algorithm registers, stores as SPKI, and logs in.
func TestFlowEveryAlgorithmRegistersAndAsserts(t *testing.T) {
	s := flowService(t)
	if s.CookieName != "_quarkus_webauthn_challenge" {
		t.Fatalf("default cookie name = %q", s.CookieName)
	}
	for _, alg := range []int64{COSEAlgES256, COSEAlgES384, COSEAlgES512, COSEAlgRS256, COSEAlgEdDSA} {
		k := flowNewKey(t, alg)
		opts, cookie, err := s.BeginRegistration("alice", []string{"old-cred"})
		if err != nil {
			t.Fatal(err)
		}
		if len(opts.ExcludeCredentials) != 1 || opts.ExcludeCredentials[0].ID != "old-cred" || opts.Attestation != "none" {
			t.Fatalf("options: %+v", opts)
		}
		reg, err := s.VerifyRegistration("alice", cookie, flowAttest(t, k, flowAttestation{challenge: opts.Challenge}))
		if err != nil {
			t.Fatalf("alg %d: register: %v", alg, err)
		}
		if reg.PublicKeyAlgorithm != alg || reg.Counter != 0 {
			t.Fatalf("alg %d: %+v", alg, reg)
		}
		stored := StoredCredential{CredentialID: reg.CredentialID, PublicKeySPKI: reg.PublicKeySPKI, PublicKeyAlgorithm: reg.PublicKeyAlgorithm}
		lookup := func(id string) (StoredCredential, error) {
			if id != reg.CredentialID {
				return StoredCredential{}, errors.New("unknown")
			}
			return stored, nil
		}
		lo, lcookie, _ := s.BeginLogin("")
		// A counterless authenticator (always 0) is accepted while the stored counter is 0.
		id, n, err := s.VerifyAssertion(lcookie, flowAssertion(t, k, flowAssert{challenge: lo.Challenge, id: reg.CredentialID}), lookup)
		if err != nil || id != reg.CredentialID || n != 0 {
			t.Fatalf("alg %d: assert: id=%s n=%d err=%v", alg, id, n, err)
		}
		// A wrong signature is refused.
		if _, _, err := s.VerifyAssertion(lcookie, flowAssertion(t, k, flowAssert{challenge: lo.Challenge, id: reg.CredentialID, counter: 1, badSig: true}), lookup); err == nil {
			t.Fatalf("alg %d: a bad signature verified", alg)
		}
		// A stored algorithm that does not fit the key type is refused.
		for _, other := range []int64{COSEAlgES256, COSEAlgES384, COSEAlgES512, COSEAlgRS256, COSEAlgEdDSA} {
			if other == alg {
				continue
			}
			mis := stored
			mis.PublicKeyAlgorithm = other
			if _, _, err := s.VerifyAssertion(lcookie, flowAssertion(t, k, flowAssert{challenge: lo.Challenge, id: reg.CredentialID, counter: 1}), func(string) (StoredCredential, error) { return mis, nil }); err == nil {
				t.Fatalf("alg %d verified as %d", alg, other)
			}
		}
	}
}

// The challenge cookie is sealed, bound to its ceremony and expires.
func TestFlowChallengeCookieRefusals(t *testing.T) {
	s := flowService(t)
	k := flowNewKey(t, COSEAlgES256)
	opts, regCookie, _ := s.BeginRegistration("alice", nil)
	att := flowAttest(t, k, flowAttestation{challenge: opts.Challenge})
	lo, loginCookie, _ := s.BeginLogin("alice")

	other, _ := New(flowRPID, "x", flowOrigin, "c", "") // random key
	_, foreignCookie, _ := other.BeginRegistration("alice", nil)

	for name, cookie := range map[string]string{
		"missing":             "",
		"not base64url":       "!!!",
		"too short":           flowB64([]byte("abc")),
		"sealed by another":   foreignCookie,
		"tampered":            regCookie[:len(regCookie)-2] + "AA",
		"a login challenge":   loginCookie,
		"sealed non-json":     flowSealRaw(t, s, []byte("not json")),
		"for another account": flowSeal(t, s, challengePayload{Challenge: opts.Challenge, Username: "mallory", Kind: "register", ExpiresAt: time.Now().Add(time.Minute).Unix()}),
	} {
		if _, err := s.VerifyRegistration("alice", cookie, att); err == nil {
			t.Errorf("registration with a %s cookie verified", name)
		}
	}
	if _, _, err := s.VerifyAssertion(regCookie, flowAssertion(t, k, flowAssert{challenge: lo.Challenge, id: "x"}), nil); err == nil {
		t.Error("an assertion against a registration challenge verified")
	}

	// Expiry: the same cookie fails once the clock passes its deadline.
	s.now = func() time.Time { return time.Now().Add(ChallengeTTL + time.Minute) }
	if _, err := s.VerifyRegistration("alice", regCookie, att); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("an expired challenge: %v", err)
	}
}

func flowSealRaw(t *testing.T, s *Service, pt []byte) string {
	t.Helper()
	nonce := make([]byte, s.gcm.NonceSize())
	_, _ = rand.Read(nonce)
	return flowB64(s.gcm.Seal(nonce, nonce, pt, nil))
}

func flowSeal(t *testing.T, s *Service, p challengePayload) string {
	t.Helper()
	c, err := s.sealChallenge(p)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Every malformed or mismatched attestation is refused.
func TestFlowAttestationRefusals(t *testing.T) {
	s := flowService(t)
	k := flowNewKey(t, COSEAlgES256)
	opts, cookie, _ := s.BeginRegistration("alice", nil)
	ch := opts.Challenge
	ec := k.cose
	withCOSE := func(mut func(m map[int64]any)) map[int64]any {
		m := map[int64]any{}
		for key, v := range ec {
			m[key] = v
		}
		mut(m)
		return m
	}
	rsaKey := flowNewKey(t, COSEAlgRS256)

	cases := map[string]json.RawMessage{
		"not json":                   json.RawMessage(`"x"`),
		"another credential type":    flowAttest(t, k, flowAttestation{challenge: ch, credType: "password"}),
		"a get ceremony":             flowAttest(t, k, flowAttestation{challenge: ch, typ: "webauthn.get"}),
		"another challenge":          flowAttest(t, k, flowAttestation{challenge: "c29tZXRoaW5nLWVsc2U"}),
		"another origin":             flowAttest(t, k, flowAttestation{challenge: ch, origin: "https://evil.example"}),
		"a cross-origin ceremony":    flowAttest(t, k, flowAttestation{challenge: ch, cross: true}),
		"another relying party":      flowAttest(t, k, flowAttestation{challenge: ch, rpID: "evil.example"}),
		"no user presence":           flowAttest(t, k, flowAttestation{challenge: ch, flags: 0x44}),
		"no attested data flag":      flowAttest(t, k, flowAttestation{challenge: ch, flags: 0x05}),
		"an empty credential id":     flowAttest(t, k, flowAttestation{challenge: ch, credID: []byte{}}),
		"a 1024-byte credential":     flowAttest(t, k, flowAttestation{challenge: ch, credID: make([]byte, 1024)}),
		"a mismatched id":            flowAttest(t, k, flowAttestation{challenge: ch, idOverride: "c29tZW9uZS1lbHNl"}),
		"a COSE key not CBOR":        flowAttest(t, k, flowAttestation{challenge: ch, cose: []byte{0xff}}),
		"a COSE key without kty":     flowAttest(t, k, flowAttestation{challenge: ch, cose: withCOSE(func(m map[int64]any) { delete(m, 1) })}),
		"a COSE key without alg":     flowAttest(t, k, flowAttestation{challenge: ch, cose: withCOSE(func(m map[int64]any) { delete(m, 3) })}),
		"an unknown curve":           flowAttest(t, k, flowAttestation{challenge: ch, cose: withCOSE(func(m map[int64]any) { m[-1] = int64(9) })}),
		"no coordinates":             flowAttest(t, k, flowAttestation{challenge: ch, cose: withCOSE(func(m map[int64]any) { delete(m, -3) })}),
		"a point off the curve":      flowAttest(t, k, flowAttestation{challenge: ch, cose: withCOSE(func(m map[int64]any) { m[-3] = make([]byte, 32) })}),
		"an unknown key type":        flowAttest(t, k, flowAttestation{challenge: ch, cose: withCOSE(func(m map[int64]any) { m[1] = int64(4) })}),
		"an RSA key without n":       flowAttest(t, k, flowAttestation{challenge: ch, cose: map[int64]any{1: int64(3), 3: COSEAlgRS256, -2: []byte{1, 0, 1}}}),
		"an RSA zero exponent":       flowAttest(t, k, flowAttestation{challenge: ch, cose: map[int64]any{1: int64(3), 3: COSEAlgRS256, -1: rsaKey.cose[-1], -2: []byte{0}}}),
		"an OKP key on X25519":       flowAttest(t, k, flowAttestation{challenge: ch, cose: map[int64]any{1: int64(1), 3: COSEAlgEdDSA, -1: int64(4), -2: make([]byte, 32)}}),
		"bad clientDataJSON":         flowReplaceResponse(t, flowAttest(t, k, flowAttestation{challenge: ch}), "clientDataJSON", "!!!"),
		"clientDataJSON not json":    flowReplaceResponse(t, flowAttest(t, k, flowAttestation{challenge: ch}), "clientDataJSON", flowB64([]byte("nope"))),
		"bad attestationObject":      flowReplaceResponse(t, flowAttest(t, k, flowAttestation{challenge: ch}), "attestationObject", "!!!"),
		"attestationObject not CBOR": flowReplaceResponse(t, flowAttest(t, k, flowAttestation{challenge: ch}), "attestationObject", flowB64([]byte{0xff, 0x00})),
		"authData too short":         flowReplaceResponse(t, flowAttest(t, k, flowAttestation{challenge: ch}), "attestationObject", flowB64(flowCBOR(t, map[string]any{"fmt": "none", "authData": make([]byte, 40)}))),
	}
	for name, att := range cases {
		if _, err := s.VerifyRegistration("alice", cookie, att); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
	// The valid one still verifies after all of that.
	if _, err := s.VerifyRegistration("alice", cookie, flowAttest(t, k, flowAttestation{challenge: ch})); err != nil {
		t.Fatalf("valid attestation: %v", err)
	}
}

func flowCBOR(t *testing.T, v any) []byte {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func flowReplaceResponse(t *testing.T, raw json.RawMessage, field, value string) json.RawMessage {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["response"].(map[string]any)[field] = value
	out, _ := json.Marshal(m)
	return out
}

// Every malformed or mismatched assertion is refused; the counter must advance.
func TestFlowAssertionRefusals(t *testing.T) {
	s := flowService(t)
	k := flowNewKey(t, COSEAlgES256)
	opts, regCookie, _ := s.BeginRegistration("alice", nil)
	reg, err := s.VerifyRegistration("alice", regCookie, flowAttest(t, k, flowAttestation{challenge: opts.Challenge}))
	if err != nil {
		t.Fatal(err)
	}
	stored := StoredCredential{CredentialID: reg.CredentialID, PublicKeySPKI: reg.PublicKeySPKI, PublicKeyAlgorithm: reg.PublicKeyAlgorithm, Counter: 5}
	lookup := func(string) (StoredCredential, error) { return stored, nil }
	lo, cookie, _ := s.BeginLogin("alice")
	ch := lo.Challenge
	valid := flowAssert{challenge: ch, id: reg.CredentialID, counter: 6}

	// rawId alone names the credential.
	if id, n, err := s.VerifyAssertion(cookie, flowAssertion(t, k, flowAssert{challenge: ch, rawID: reg.CredentialID + "==", counter: 6}), lookup); err != nil || id != reg.CredentialID || n != 6 {
		t.Fatalf("rawId assertion: id=%s n=%d err=%v", id, n, err)
	}

	mod := func(f func(a *flowAssert)) json.RawMessage {
		a := valid
		f(&a)
		return flowAssertion(t, k, a)
	}
	cases := map[string]struct {
		raw    json.RawMessage
		lookup func(string) (StoredCredential, error)
	}{
		"not json":                {json.RawMessage(`[]`), lookup},
		"another credential type": {mod(func(a *flowAssert) { a.credType = "otp" }), lookup},
		"no credential id":        {mod(func(a *flowAssert) { a.id = "" }), lookup},
		"a create ceremony":       {mod(func(a *flowAssert) { a.typ = "webauthn.create" }), lookup},
		"another origin":          {mod(func(a *flowAssert) { a.origin = "http://localhost:4200" }), lookup},
		"another relying party":   {mod(func(a *flowAssert) { a.rpID = "evil.example" }), lookup},
		"no user presence":        {mod(func(a *flowAssert) { a.flags = 0x04 }), lookup},
		"a counter that stood":    {mod(func(a *flowAssert) { a.counter = 5 }), lookup},
		"a counter that fell":     {mod(func(a *flowAssert) { a.counter = 0 }), lookup},
		"an unknown credential":   {flowAssertion(t, k, valid), func(string) (StoredCredential, error) { return StoredCredential{}, errors.New("no such credential") }},
		"a stored key that is no SPKI": {flowAssertion(t, k, valid), func(string) (StoredCredential, error) {
			return StoredCredential{PublicKeySPKI: []byte("junk"), PublicKeyAlgorithm: COSEAlgES256}, nil
		}},
		"an unsupported algorithm": {flowAssertion(t, k, valid), func(string) (StoredCredential, error) {
			c := stored
			c.PublicKeyAlgorithm = -65535
			return c, nil
		}},
		"bad clientDataJSON":      {flowReplaceResponse(t, flowAssertion(t, k, valid), "clientDataJSON", "!!!"), lookup},
		"bad authenticatorData":   {flowReplaceResponse(t, flowAssertion(t, k, valid), "authenticatorData", "!!!"), lookup},
		"short authenticatorData": {flowReplaceResponse(t, flowAssertion(t, k, valid), "authenticatorData", flowB64(make([]byte, 36))), lookup},
		"bad signature encoding":  {flowReplaceResponse(t, flowAssertion(t, k, valid), "signature", "!!!"), lookup},
	}
	for name, c := range cases {
		if _, _, err := s.VerifyAssertion(cookie, c.raw, c.lookup); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
	if _, _, err := s.VerifyAssertion("", flowAssertion(t, k, valid), lookup); err == nil {
		t.Error("no challenge cookie: verified")
	}
	if _, n, err := s.VerifyAssertion(cookie, flowAssertion(t, k, valid), lookup); err != nil || n != 6 {
		t.Fatalf("valid assertion: n=%d err=%v", n, err)
	}
}

func TestFlowAsInt64(t *testing.T) {
	for _, c := range []struct {
		in   any
		want int64
		ok   bool
	}{{int64(-7), -7, true}, {uint64(3), 3, true}, {int(2), 2, true}, {"x", 0, false}, {nil, 0, false}} {
		if got, ok := asInt64(c.in); got != c.want || ok != c.ok {
			t.Errorf("asInt64(%v) = %d,%v", c.in, got, ok)
		}
	}
}
