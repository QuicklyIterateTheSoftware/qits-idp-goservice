package webauthn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func TestWebAuthnES256RoundTripAndCounterReplay(t *testing.T) {
	svc, err := New("wohlben.eu", "qits platform", "https://idp.qits.wohlben.eu", "_quarkus_webauthn_challenge", "test-secret")
	if err != nil {
		t.Fatalf("new service: %v", err)
	}

	// 1. Begin registration
	opts, regCookie, err := svc.BeginRegistration("alice", nil)
	if err != nil {
		t.Fatalf("begin registration: %v", err)
	}
	if opts.RP.ID != "wohlben.eu" || opts.User.Name != "alice" || opts.Challenge == "" {
		t.Fatalf("unexpected creation options: %+v", opts)
	}

	// Build a synthetic ES256 authenticator attestation
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ec key: %v", err)
	}
	credID := []byte("0123456789abcdef")
	coseKey, err := cbor.Marshal(map[int64]any{
		1:  int64(2), // EC2
		3:  COSEAlgES256,
		-1: int64(1), // P-256
		-2: pad32(ecKey.PublicKey.X.Bytes()),
		-3: pad32(ecKey.PublicKey.Y.Bytes()),
	})
	if err != nil {
		t.Fatalf("marshal cose key: %v", err)
	}

	rpHash := sha256.Sum256([]byte("wohlben.eu"))
	var authData []byte
	authData = append(authData, rpHash[:]...)
	authData = append(authData, 0x45) // UP | UV | AT
	var cnt [4]byte
	binary.BigEndian.PutUint32(cnt[:], 1)
	authData = append(authData, cnt[:]...)
	authData = append(authData, make([]byte, 16)...) // AAGUID zeros
	var idLen [2]byte
	binary.BigEndian.PutUint16(idLen[:], uint16(len(credID)))
	authData = append(authData, idLen[:]...)
	authData = append(authData, credID...)
	authData = append(authData, coseKey...)

	attObj, err := cbor.Marshal(map[string]any{
		"fmt":      "none",
		"attStmt":  map[string]any{},
		"authData": authData,
	})
	if err != nil {
		t.Fatalf("marshal attObj: %v", err)
	}
	cdJSON, _ := json.Marshal(map[string]any{
		"type":      "webauthn.create",
		"challenge": opts.Challenge,
		"origin":    "https://idp.qits.wohlben.eu",
	})
	credIDB64 := base64.RawURLEncoding.EncodeToString(credID)
	attInput, _ := json.Marshal(map[string]any{
		"id":    credIDB64,
		"rawId": credIDB64,
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cdJSON),
			"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
		},
	})

	verified, err := svc.VerifyRegistration("alice", regCookie, attInput)
	if err != nil {
		t.Fatalf("verify registration: %v", err)
	}
	if verified.CredentialID != credIDB64 || verified.PublicKeyAlgorithm != COSEAlgES256 || verified.Counter != 1 {
		t.Fatalf("unexpected verified registration: %+v", verified)
	}
	if len(verified.PublicKeySPKI) == 0 {
		t.Fatal("expected non-empty X.509 SPKI DER bytes")
	}

	// 2. Begin login and verify assertion using stored SPKI DER bytes
	reqOpts, loginCookie, err := svc.BeginLogin("alice")
	if err != nil {
		t.Fatalf("begin login: %v", err)
	}

	makeAssertion := func(counter uint32) json.RawMessage {
		var ad []byte
		ad = append(ad, rpHash[:]...)
		ad = append(ad, 0x05) // UP | UV
		var c [4]byte
		binary.BigEndian.PutUint32(c[:], counter)
		ad = append(ad, c[:]...)
		lcd, _ := json.Marshal(map[string]any{
			"type":      "webauthn.get",
			"challenge": reqOpts.Challenge,
			"origin":    "https://idp.qits.wohlben.eu",
		})
		cdHash := sha256.Sum256(lcd)
		msg := append(append([]byte(nil), ad...), cdHash[:]...)
		digest := sha256.Sum256(msg)
		sig, err := ecdsa.SignASN1(rand.Reader, ecKey, digest[:])
		if err != nil {
			t.Fatalf("sign assertion: %v", err)
		}
		raw, _ := json.Marshal(map[string]any{
			"id":    credIDB64,
			"rawId": credIDB64,
			"type":  "public-key",
			"response": map[string]any{
				"clientDataJSON":    base64.RawURLEncoding.EncodeToString(lcd),
				"authenticatorData": base64.RawURLEncoding.EncodeToString(ad),
				"signature":         base64.RawURLEncoding.EncodeToString(sig),
			},
		})
		return raw
	}

	stored := StoredCredential{
		CredentialID:       verified.CredentialID,
		PublicKeySPKI:      verified.PublicKeySPKI,
		PublicKeyAlgorithm: verified.PublicKeyAlgorithm,
		Counter:            verified.Counter,
	}

	gotID, newCnt, err := svc.VerifyAssertion(loginCookie, makeAssertion(2), func(id string) (StoredCredential, error) {
		return stored, nil
	})
	if err != nil {
		t.Fatalf("verify assertion: %v", err)
	}
	if gotID != credIDB64 || newCnt != 2 {
		t.Fatalf("unexpected assertion result: id=%s cnt=%d", gotID, newCnt)
	}

	// 3. Replayed counter (<= stored counter) must be rejected
	stored.Counter = 2
	if _, _, err := svc.VerifyAssertion(loginCookie, makeAssertion(2), func(id string) (StoredCredential, error) {
		return stored, nil
	}); err == nil {
		t.Fatal("expected replayed counter to be rejected")
	}
}

func pad32(b []byte) []byte {
	if len(b) >= 32 {
		return b[len(b)-32:]
	}
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}
