package webauthn

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/google/uuid"
)

const (
	ChallengeTimeoutMS = 300000
	ChallengeTTL       = 5 * time.Minute

	COSEAlgES256 int64 = -7
	COSEAlgES384 int64 = -35
	COSEAlgES512 int64 = -36
	COSEAlgEdDSA int64 = -8
	COSEAlgRS256 int64 = -257
)

// Service handles WebAuthn challenge creation/encryption and attestation/assertion verification.
// Stored public keys use X.509 SPKI DER + signed COSE algorithm ID, matching Java
// quarkus-security-webauthn (WebAuthnCredentialRecord.RequiredPersistedData) verbatim.
type Service struct {
	RPID       string
	RPName     string
	Origin     string
	CookieName string
	gcm        cipher.AEAD
	now        func() time.Time
}

// New constructs a Service with an AES-256-GCM key derived from secretKey (or freshly generated).
func New(rpID, rpName, origin, cookieName, secretKey string) (*Service, error) {
	var key [32]byte
	if secretKey != "" {
		key = sha256.Sum256([]byte(secretKey))
	} else {
		if _, err := rand.Read(key[:]); err != nil {
			return nil, err
		}
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if cookieName == "" {
		cookieName = "_quarkus_webauthn_challenge"
	}
	return &Service{
		RPID:       rpID,
		RPName:     rpName,
		Origin:     origin,
		CookieName: cookieName,
		gcm:        gcm,
		now:        time.Now,
	}, nil
}

// Wire JSON types matching qits-idp-frontend and golden masters byte-for-byte.

type RPInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type UserInfo struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
}

type PubKeyCredParam struct {
	Type string `json:"type"`
	Alg  int64  `json:"alg"`
}

type CredentialDescriptor struct {
	Type       string   `json:"type"`
	ID         string   `json:"id"`
	Transports []string `json:"transports,omitempty"`
}

type AuthenticatorSelection struct {
	RequireResidentKey bool   `json:"requireResidentKey"`
	ResidentKey        string `json:"residentKey"`
	UserVerification   string `json:"userVerification"`
}

type CreationOptions struct {
	RP                     RPInfo                 `json:"rp"`
	User                   UserInfo               `json:"user"`
	Challenge              string                 `json:"challenge"`
	PubKeyCredParams       []PubKeyCredParam      `json:"pubKeyCredParams"`
	Timeout                int                    `json:"timeout"`
	ExcludeCredentials     []CredentialDescriptor `json:"excludeCredentials"`
	AuthenticatorSelection AuthenticatorSelection `json:"authenticatorSelection"`
	Attestation            string                 `json:"attestation"`
	Extensions             map[string]any         `json:"extensions"`
}

type RequestOptions struct {
	Challenge        string                 `json:"challenge"`
	Timeout          int                    `json:"timeout"`
	RPID             string                 `json:"rpId"`
	AllowCredentials []CredentialDescriptor `json:"allowCredentials"`
	UserVerification string                 `json:"userVerification"`
}

type challengePayload struct {
	Challenge string `json:"c"`
	Username  string `json:"u,omitempty"`
	Kind      string `json:"k"` // "register" or "login"
	ExpiresAt int64  `json:"e"`
}

func (s *Service) sealChallenge(p challengePayload) (string, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, s.gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := s.gcm.Seal(nonce, nonce, raw, nil)
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (s *Service) openChallenge(cookieVal string) (challengePayload, error) {
	var p challengePayload
	if cookieVal == "" {
		return p, errors.New("missing challenge cookie")
	}
	raw, err := base64.RawURLEncoding.DecodeString(cookieVal)
	if err != nil {
		return p, fmt.Errorf("decode challenge cookie: %w", err)
	}
	if len(raw) < s.gcm.NonceSize() {
		return p, errors.New("short challenge cookie")
	}
	nonce := raw[:s.gcm.NonceSize()]
	ct := raw[s.gcm.NonceSize():]
	pt, err := s.gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return p, fmt.Errorf("decrypt challenge cookie: %w", err)
	}
	if err := json.Unmarshal(pt, &p); err != nil {
		return p, err
	}
	if s.now().Unix() > p.ExpiresAt {
		return p, errors.New("challenge expired")
	}
	return p, nil
}

// BeginRegistration produces CreationOptions and the encrypted challenge cookie value.
func (s *Service) BeginRegistration(username string, excludeIDs []string) (CreationOptions, string, error) {
	chalBuf := make([]byte, 32)
	if _, err := rand.Read(chalBuf); err != nil {
		return CreationOptions{}, "", err
	}
	userHandle := make([]byte, 32)
	if _, err := rand.Read(userHandle); err != nil {
		return CreationOptions{}, "", err
	}
	challenge := base64.RawURLEncoding.EncodeToString(chalBuf)

	excludes := make([]CredentialDescriptor, 0, len(excludeIDs))
	for _, id := range excludeIDs {
		excludes = append(excludes, CredentialDescriptor{Type: "public-key", ID: id})
	}

	opts := CreationOptions{
		RP: RPInfo{ID: s.RPID, Name: s.RPName},
		User: UserInfo{
			ID:          base64.RawURLEncoding.EncodeToString(userHandle),
			Name:        username,
			DisplayName: username,
		},
		Challenge: challenge,
		PubKeyCredParams: []PubKeyCredParam{
			{Type: "public-key", Alg: COSEAlgES256},
			{Type: "public-key", Alg: COSEAlgRS256},
		},
		Timeout:            ChallengeTimeoutMS,
		ExcludeCredentials: excludes,
		AuthenticatorSelection: AuthenticatorSelection{
			RequireResidentKey: true,
			ResidentKey:        "required",
			UserVerification:   "required",
		},
		Attestation: "none",
		Extensions:  map[string]any{},
	}

	cookieVal, err := s.sealChallenge(challengePayload{
		Challenge: challenge,
		Username:  username,
		Kind:      "register",
		ExpiresAt: s.now().Add(ChallengeTTL).Unix(),
	})
	if err != nil {
		return CreationOptions{}, "", err
	}
	return opts, cookieVal, nil
}

// BeginLogin produces RequestOptions (always empty allowCredentials to prevent user enumeration)
// and the encrypted challenge cookie value.
func (s *Service) BeginLogin(username string) (RequestOptions, string, error) {
	chalBuf := make([]byte, 32)
	if _, err := rand.Read(chalBuf); err != nil {
		return RequestOptions{}, "", err
	}
	challenge := base64.RawURLEncoding.EncodeToString(chalBuf)
	opts := RequestOptions{
		Challenge:        challenge,
		Timeout:          ChallengeTimeoutMS,
		RPID:             s.RPID,
		AllowCredentials: []CredentialDescriptor{},
		UserVerification: "required",
	}
	cookieVal, err := s.sealChallenge(challengePayload{
		Challenge: challenge,
		Username:  username,
		Kind:      "login",
		ExpiresAt: s.now().Add(ChallengeTTL).Unix(),
	})
	if err != nil {
		return RequestOptions{}, "", err
	}
	return opts, cookieVal, nil
}

type AttestationInput struct {
	ID       string `json:"id"`
	RawID    string `json:"rawId"`
	Type     string `json:"type"`
	Response struct {
		ClientDataJSON    string `json:"clientDataJSON"`
		AttestationObject string `json:"attestationObject"`
	} `json:"response"`
}

type AssertionInput struct {
	ID       string `json:"id"`
	RawID    string `json:"rawId"`
	Type     string `json:"type"`
	Response struct {
		ClientDataJSON    string  `json:"clientDataJSON"`
		AuthenticatorData string  `json:"authenticatorData"`
		Signature         string  `json:"signature"`
		UserHandle        *string `json:"userHandle"`
	} `json:"response"`
}

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

// VerifiedRegistration holds the persisted authenticator fields extracted from an attestation.
type VerifiedRegistration struct {
	CredentialID       string
	AAGUID             uuid.UUID
	PublicKeySPKI      []byte
	PublicKeyAlgorithm int64
	Counter            int64
}

// VerifyRegistration validates an attestation response against the encrypted challenge cookie.
func (s *Service) VerifyRegistration(username, cookieVal string, rawAttestation json.RawMessage) (VerifiedRegistration, error) {
	var out VerifiedRegistration
	ch, err := s.openChallenge(cookieVal)
	if err != nil {
		return out, err
	}
	if ch.Kind != "register" || ch.Username != username {
		return out, errors.New("challenge does not match registration")
	}
	var att AttestationInput
	if err := json.Unmarshal(rawAttestation, &att); err != nil {
		return out, fmt.Errorf("parse attestation: %w", err)
	}
	if att.Type != "" && att.Type != "public-key" {
		return out, errors.New("unsupported credential type")
	}

	cdBytes, err := decodeB64URL(att.Response.ClientDataJSON)
	if err != nil {
		return out, fmt.Errorf("decode clientDataJSON: %w", err)
	}
	if err := s.verifyClientData(cdBytes, "webauthn.create", ch.Challenge); err != nil {
		return out, err
	}

	attObjBytes, err := decodeB64URL(att.Response.AttestationObject)
	if err != nil {
		return out, fmt.Errorf("decode attestationObject: %w", err)
	}
	var attObj struct {
		Fmt      string `cbor:"fmt"`
		AuthData []byte `cbor:"authData"`
	}
	if err := cbor.Unmarshal(attObjBytes, &attObj); err != nil {
		return out, fmt.Errorf("decode attestationObject CBOR: %w", err)
	}

	// authData layout: rpIdHash(32) || flags(1) || signCount(4) || attestedCredentialData
	ad := attObj.AuthData
	if len(ad) < 37+16+2 {
		return out, errors.New("authenticatorData too short for attested credential")
	}
	if err := s.verifyRPIDHash(ad[:32]); err != nil {
		return out, err
	}
	flags := ad[32]
	if flags&0x01 == 0 { // UP
		return out, errors.New("user presence flag not set")
	}
	if flags&0x40 == 0 { // AT
		return out, errors.New("attested credential data flag not set")
	}
	signCount := int64(binary.BigEndian.Uint32(ad[33:37]))

	aaguid, err := uuid.FromBytes(ad[37:53])
	if err != nil {
		return out, err
	}
	credIDLen := int(binary.BigEndian.Uint16(ad[53:55]))
	if credIDLen == 0 || credIDLen > 1023 || len(ad) < 55+credIDLen {
		return out, errors.New("invalid credential ID length")
	}
	credIDBytes := ad[55 : 55+credIDLen]
	credIDStr := base64.RawURLEncoding.EncodeToString(credIDBytes)
	if att.ID != "" && strings.TrimRight(att.ID, "=") != credIDStr {
		return out, errors.New("attestation credential ID mismatch")
	}

	coseBytes := ad[55+credIDLen:]
	pubKey, alg, err := parseCOSEKey(coseBytes)
	if err != nil {
		return out, fmt.Errorf("parse COSE public key: %w", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(pubKey)
	if err != nil {
		return out, fmt.Errorf("marshal SPKI public key: %w", err)
	}

	return VerifiedRegistration{
		CredentialID:       credIDStr,
		AAGUID:             aaguid,
		PublicKeySPKI:      spki,
		PublicKeyAlgorithm: alg,
		Counter:            signCount,
	}, nil
}

// StoredCredential is the stored authenticator data needed to verify an assertion.
type StoredCredential struct {
	CredentialID       string
	PublicKeySPKI      []byte
	PublicKeyAlgorithm int64
	Counter            int64
}

// VerifyAssertion validates a WebAuthn assertion and returns the verified credential ID and new counter.
func (s *Service) VerifyAssertion(
	cookieVal string,
	rawAssertion json.RawMessage,
	lookup func(credentialID string) (StoredCredential, error),
) (credentialID string, newCounter int64, err error) {
	ch, err := s.openChallenge(cookieVal)
	if err != nil {
		return "", 0, err
	}
	if ch.Kind != "login" {
		return "", 0, errors.New("challenge is not a login challenge")
	}
	var asrt AssertionInput
	if err := json.Unmarshal(rawAssertion, &asrt); err != nil {
		return "", 0, fmt.Errorf("parse assertion: %w", err)
	}
	if asrt.Type != "" && asrt.Type != "public-key" {
		return "", 0, errors.New("unsupported credential type")
	}
	credID := strings.TrimRight(asrt.ID, "=")
	if credID == "" && asrt.RawID != "" {
		credID = strings.TrimRight(asrt.RawID, "=")
	}
	if credID == "" {
		return "", 0, errors.New("missing credential id")
	}

	cdBytes, err := decodeB64URL(asrt.Response.ClientDataJSON)
	if err != nil {
		return "", 0, fmt.Errorf("decode clientDataJSON: %w", err)
	}
	if err := s.verifyClientData(cdBytes, "webauthn.get", ch.Challenge); err != nil {
		return "", 0, err
	}

	authData, err := decodeB64URL(asrt.Response.AuthenticatorData)
	if err != nil {
		return "", 0, fmt.Errorf("decode authenticatorData: %w", err)
	}
	if len(authData) < 37 {
		return "", 0, errors.New("authenticatorData too short")
	}
	if err := s.verifyRPIDHash(authData[:32]); err != nil {
		return "", 0, err
	}
	if authData[32]&0x01 == 0 {
		return "", 0, errors.New("user presence flag not set")
	}
	sig, err := decodeB64URL(asrt.Response.Signature)
	if err != nil {
		return "", 0, fmt.Errorf("decode signature: %w", err)
	}

	stored, err := lookup(credID)
	if err != nil {
		return "", 0, err
	}
	pub, err := x509.ParsePKIXPublicKey(stored.PublicKeySPKI)
	if err != nil {
		return "", 0, fmt.Errorf("parse stored SPKI key: %w", err)
	}

	cdHash := sha256.Sum256(cdBytes)
	signed := make([]byte, len(authData)+len(cdHash))
	copy(signed, authData)
	copy(signed[len(authData):], cdHash[:])

	if err := verifySignature(pub, stored.PublicKeyAlgorithm, signed, sig); err != nil {
		return "", 0, err
	}

	signCount := int64(binary.BigEndian.Uint32(authData[33:37]))
	if (signCount > 0 || stored.Counter > 0) && signCount <= stored.Counter {
		return "", 0, errors.New("signature counter did not advance")
	}
	return credID, signCount, nil
}

func (s *Service) verifyClientData(raw []byte, expectedType, expectedChallenge string) error {
	var cd clientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return fmt.Errorf("parse clientDataJSON: %w", err)
	}
	if cd.Type != expectedType {
		return fmt.Errorf("unexpected clientData type %q", cd.Type)
	}
	if subtle.ConstantTimeCompare([]byte(strings.TrimRight(cd.Challenge, "=")), []byte(expectedChallenge)) != 1 {
		return errors.New("challenge mismatch")
	}
	if cd.Origin != s.Origin {
		return fmt.Errorf("origin %q does not match %q", cd.Origin, s.Origin)
	}
	if cd.CrossOrigin {
		return errors.New("cross-origin ceremony refused")
	}
	return nil
}

func (s *Service) verifyRPIDHash(got []byte) error {
	want := sha256.Sum256([]byte(s.RPID))
	if !bytes.Equal(got, want[:]) {
		return errors.New("rpIdHash mismatch")
	}
	return nil
}

func decodeB64URL(s string) ([]byte, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	return base64.RawURLEncoding.DecodeString(s)
}

func parseCOSEKey(raw []byte) (crypto.PublicKey, int64, error) {
	var m map[int64]any
	dec := cbor.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&m); err != nil {
		return nil, 0, err
	}
	kty, ok := asInt64(m[1])
	if !ok {
		return nil, 0, errors.New("COSE key missing kty")
	}
	alg, ok := asInt64(m[3])
	if !ok {
		return nil, 0, errors.New("COSE key missing alg")
	}
	switch kty {
	case 2: // EC2
		crv, _ := asInt64(m[-1])
		xBytes, _ := m[-2].([]byte)
		yBytes, _ := m[-3].([]byte)
		var curve elliptic.Curve
		switch crv {
		case 1:
			curve = elliptic.P256()
		case 2:
			curve = elliptic.P384()
		case 3:
			curve = elliptic.P521()
		default:
			return nil, 0, fmt.Errorf("unsupported EC2 curve %d", crv)
		}
		if len(xBytes) == 0 || len(yBytes) == 0 {
			return nil, 0, errors.New("EC2 key missing coordinates")
		}
		x := new(big.Int).SetBytes(xBytes)
		y := new(big.Int).SetBytes(yBytes)
		if !curve.IsOnCurve(x, y) {
			return nil, 0, errors.New("EC2 point not on curve")
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, alg, nil
	case 3: // RSA
		nBytes, _ := m[-1].([]byte)
		eBytes, _ := m[-2].([]byte)
		if len(nBytes) == 0 || len(eBytes) == 0 {
			return nil, 0, errors.New("RSA COSE key missing n or e")
		}
		e := int(new(big.Int).SetBytes(eBytes).Int64())
		if e <= 0 {
			return nil, 0, errors.New("invalid RSA exponent")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: e}, alg, nil
	case 1: // OKP (Ed25519)
		crv, _ := asInt64(m[-1])
		xBytes, _ := m[-2].([]byte)
		if crv != 6 || len(xBytes) != ed25519.PublicKeySize {
			return nil, 0, errors.New("unsupported OKP key")
		}
		return ed25519.PublicKey(xBytes), alg, nil
	default:
		return nil, 0, fmt.Errorf("unsupported COSE kty %d", kty)
	}
}

func asInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case uint64:
		return int64(n), true
	case int:
		return int64(n), true
	default:
		return 0, false
	}
}

func verifySignature(pub crypto.PublicKey, alg int64, signed, sig []byte) error {
	switch alg {
	case COSEAlgES256:
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("key type mismatch for ES256")
		}
		h := sha256.Sum256(signed)
		if !ecdsa.VerifyASN1(ecPub, h[:], sig) {
			return errors.New("ES256 signature verification failed")
		}
		return nil
	case COSEAlgES384:
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("key type mismatch for ES384")
		}
		h := sha512.Sum384(signed)
		if !ecdsa.VerifyASN1(ecPub, h[:], sig) {
			return errors.New("ES384 signature verification failed")
		}
		return nil
	case COSEAlgES512:
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("key type mismatch for ES512")
		}
		h := sha512.Sum512(signed)
		if !ecdsa.VerifyASN1(ecPub, h[:], sig) {
			return errors.New("ES512 signature verification failed")
		}
		return nil
	case COSEAlgRS256:
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("key type mismatch for RS256")
		}
		h := sha256.Sum256(signed)
		if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, h[:], sig); err != nil {
			return fmt.Errorf("RS256 signature verification failed: %w", err)
		}
		return nil
	case COSEAlgEdDSA:
		edPub, ok := pub.(ed25519.PublicKey)
		if !ok {
			return errors.New("key type mismatch for EdDSA")
		}
		if !ed25519.Verify(edPub, signed, sig) {
			return errors.New("EdDSA signature verification failed")
		}
		return nil
	default:
		return fmt.Errorf("unsupported COSE algorithm %d", alg)
	}
}
