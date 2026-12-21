package crypto

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

var b64url = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func TestRandomGenerators(t *testing.T) {
	cred, err := RandomCredential()
	if err != nil || len(cred) != 43 || !b64url.MatchString(cred) {
		t.Errorf("credential %q %v", cred, err)
	}
	pw, err := RandomPassword()
	if err != nil || len(pw) != 32 || !b64url.MatchString(pw) {
		t.Errorf("password %q %v", pw, err)
	}
	other, _ := RandomCredential()
	if cred == other {
		t.Error("credentials repeat")
	}
	tok, err := MintOpaqueToken()
	if err != nil || !strings.HasPrefix(tok, "qits_tok_") || len(tok) != len("qits_tok_")+43 {
		t.Errorf("token %q %v", tok, err)
	}
	for n, want := range map[int]int{0: 0, 1: 2, 2: 3, 3: 4, 16: 22} {
		s, err := RandomBytes(n)
		if err != nil || len(s) != want {
			t.Errorf("RandomBytes(%d) = %q %v", n, s, err)
		}
	}
}

func TestHashSecretWireFormat(t *testing.T) {
	// Fixed vector: SHA-256("") = e3b0c442... ; base64url without padding.
	if got, want := HashSecret(""), "sha-256:47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"; got != want {
		t.Errorf("HashSecret(\"\") = %q, want %q", got, want)
	}
	sum := sha256.Sum256([]byte("hunter2"))
	want := "sha-256:" + base64.RawURLEncoding.EncodeToString(sum[:])
	got := HashSecret("hunter2")
	if got != want || strings.ContainsAny(got, "=+/") || len(got) != len("sha-256:")+43 {
		t.Errorf("HashSecret = %q", got)
	}
}

func TestMatchSecret(t *testing.T) {
	stored := HashSecret("s3cret")
	cases := []struct {
		name         string
		stored, cand string
		want         bool
	}{
		{"match", stored, "s3cret", true},
		{"wrong candidate", stored, "S3cret", false},
		{"empty candidate", stored, "", false},
		{"empty stored", "", "s3cret", false},
		{"plaintext stored", "s3cret", "s3cret", false},
		{"other scheme", "bcrypt:" + stored[len("sha-256:"):], "s3cret", false},
		{"padded hash", stored + "=", "s3cret", false},
		{"truncated hash", stored[:len(stored)-1], "s3cret", false},
		{"uppercase prefix", "SHA-256:" + stored[len("sha-256:"):], "s3cret", false},
		{"prefix only", "sha-256:", "s3cret", false},
	}
	for _, c := range cases {
		if got := MatchSecret(c.stored, c.cand); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

func TestHashPassword(t *testing.T) {
	if _, err := HashPassword(""); err == nil {
		t.Error("empty password hashed")
	}
	h, err := HashPassword("correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "bcrypt:$2a$10$") {
		t.Errorf("wire format = %q", h)
	}
	if cost, err := bcrypt.Cost([]byte(strings.TrimPrefix(h, "bcrypt:"))); err != nil || cost != 10 {
		t.Errorf("cost %d %v", cost, err)
	}
	h2, _ := HashPassword("correct horse")
	if h == h2 {
		t.Error("hash is not salted")
	}
	if !VerifyPassword(h, "correct horse") || !VerifyPassword(h2, "correct horse") {
		t.Error("own hash does not verify")
	}
	if VerifyPassword(h, "wrong") {
		t.Error("wrong password verified")
	}
	// a hash written by the Java side ($2a$ from BcryptUtil) verifies
	java, _ := bcrypt.GenerateFromPassword([]byte("pw"), 10)
	if !VerifyPassword("bcrypt:"+string(java), "pw") {
		t.Error("foreign $2a$10 hash does not verify")
	}
}

func TestVerifyPasswordRejectsMalformed(t *testing.T) {
	h, _ := HashPassword("pw")
	raw := strings.TrimPrefix(h, "bcrypt:")
	for name, stored := range map[string]string{
		"empty":           "",
		"no prefix":       raw,
		"wrong prefix":    "sha-256:" + raw,
		"upper prefix":    "BCRYPT:" + raw,
		"prefix only":     "bcrypt:",
		"garbage":         "bcrypt:not-a-hash",
		"truncated":       h[:len(h)-10],
		"double prefix":   "bcrypt:" + h,
		"sha as password": HashSecret("pw"),
	} {
		if VerifyPassword(stored, "pw") {
			t.Errorf("%s verified", name)
		}
	}
	if VerifyPassword(h, "") {
		t.Error("empty candidate verified")
	}
}

func TestVerifyPKCES256(t *testing.T) {
	// RFC 7636 appendix B
	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	if !VerifyPKCES256(verifier, challenge) {
		t.Error("RFC 7636 vector refused")
	}
	for name, c := range map[string][2]string{
		"wrong verifier":  {verifier + "x", challenge},
		"wrong challenge": {verifier, challenge[:len(challenge)-1] + "A"},
		"empty verifier":  {"", challenge},
		"empty challenge": {verifier, ""},
		"padded":          {verifier, challenge + "="},
	} {
		if VerifyPKCES256(c[0], c[1]) {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestGenerateRSAKeyAndPEMFormats(t *testing.T) {
	kid, priv, privPEM, pubPEM, err := GenerateRSAKey(512) // clamped to 2048
	if err != nil {
		t.Fatal(err)
	}
	if priv.N.BitLen() != 2048 {
		t.Errorf("bits = %d", priv.N.BitLen())
	}
	if len(kid) != 22 || !b64url.MatchString(kid) {
		t.Errorf("kid %q", kid)
	}
	if b, _ := pem.Decode([]byte(privPEM)); b == nil || b.Type != "PRIVATE KEY" {
		t.Errorf("private PEM type: %q", privPEM[:30])
	}
	if b, _ := pem.Decode([]byte(pubPEM)); b == nil || b.Type != "PUBLIC KEY" {
		t.Errorf("public PEM type: %q", pubPEM[:30])
	}
	if !strings.HasPrefix(privPEM, "-----BEGIN PRIVATE KEY-----\n") || !strings.HasPrefix(pubPEM, "-----BEGIN PUBLIC KEY-----\n") {
		t.Error("PEM armour")
	}

	parsedPriv, err := ParsePKCS8PrivateKeyPEM(privPEM)
	if err != nil || !parsedPriv.Equal(priv) {
		t.Fatalf("private round trip: %v", err)
	}
	parsedPub, err := ParsePKIXPublicKeyPEM(pubPEM)
	if err != nil || !parsedPub.Equal(&priv.PublicKey) {
		t.Fatalf("public round trip: %v", err)
	}

	// RS256 sign with the stored private key, verify with the published public key
	digest := sha256.Sum256([]byte("header.payload"))
	sig, err := rsa.SignPKCS1v15(nil, parsedPriv, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := rsa.VerifyPKCS1v15(parsedPub, crypto.SHA256, digest[:], sig); err != nil {
		t.Errorf("RS256 verify: %v", err)
	}
	other := sha256.Sum256([]byte("header.tampered"))
	if rsa.VerifyPKCS1v15(parsedPub, crypto.SHA256, other[:], sig) == nil {
		t.Error("tampered payload verified")
	}

	jwk := PublicKeyToJWK(kid, "RS256", parsedPub)
	if jwk.Kty != "RSA" || jwk.Use != "sig" || jwk.Alg != "RS256" || jwk.Kid != kid || jwk.E != "AQAB" {
		t.Errorf("jwk = %+v", jwk)
	}
	n, err := base64.RawURLEncoding.DecodeString(jwk.N)
	if err != nil || new(big.Int).SetBytes(n).Cmp(priv.N) != 0 {
		t.Errorf("jwk n mismatch: %v", err)
	}
}

func TestParsePKCS8PrivateKeyPEMFallbacks(t *testing.T) {
	_, priv, privPEM, _, err := GenerateRSAKey(2048)
	if err != nil {
		t.Fatal(err)
	}
	// PKCS#1 fallback
	pkcs1 := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509MarshalPKCS1(priv)})
	got, err := ParsePKCS8PrivateKeyPEM(string(pkcs1))
	if err != nil || !got.Equal(priv) {
		t.Errorf("pkcs1 fallback: %v", err)
	}
	// leading text before the block is tolerated by the PEM decoder
	if _, err := ParsePKCS8PrivateKeyPEM("junk\n" + privPEM); err != nil {
		t.Errorf("preamble: %v", err)
	}
	for name, in := range map[string]string{
		"empty":        "",
		"not pem":      "hello",
		"bad der":      string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("junk")})),
		"public block": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte{1, 2, 3}})),
	} {
		if _, err := ParsePKCS8PrivateKeyPEM(in); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestParseNonRSAKeysRefused(t *testing.T) {
	ecPriv, ecPub := ecKeyPEMs(t)
	if _, err := ParsePKCS8PrivateKeyPEM(ecPriv); err == nil || !strings.Contains(err.Error(), "expected RSA private key") {
		t.Errorf("EC private: %v", err)
	}
	if _, err := ParsePKIXPublicKeyPEM(ecPub); err == nil || !strings.Contains(err.Error(), "expected RSA public key") {
		t.Errorf("EC public: %v", err)
	}
}

func TestParsePKIXPublicKeyPEMRefusals(t *testing.T) {
	for name, in := range map[string]string{
		"empty":   "",
		"not pem": "hello",
		"bad der": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("junk")})),
	} {
		if _, err := ParsePKIXPublicKeyPEM(in); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestHashPasswordTooLong(t *testing.T) {
	// bcrypt refuses inputs over 72 bytes rather than silently truncating
	if _, err := HashPassword(strings.Repeat("a", 73)); err == nil {
		t.Error("73-byte password hashed")
	}
	if _, err := HashPassword(strings.Repeat("a", 72)); err != nil {
		t.Errorf("72-byte password refused: %v", err)
	}
}

func TestMarshalRefusesUnusableKeys(t *testing.T) {
	if _, err := MarshalPKCS8PrivateKeyPEM(&rsa.PrivateKey{}); err == nil {
		t.Error("empty private key marshalled")
	}
	if _, err := MarshalPKIXPublicKeyPEM(&rsa.PublicKey{}); err == nil {
		t.Error("empty public key marshalled")
	}
}
