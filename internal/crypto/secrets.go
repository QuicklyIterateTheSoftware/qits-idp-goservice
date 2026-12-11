package crypto

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

const (
	SecretHashPrefix   = "sha-256:"
	PasswordHashPrefix = "bcrypt:"
	TokenValuePrefix   = "qits_tok_"
	CredentialBytes    = 32
	PasswordBytes      = 24
	BcryptCost         = 10
)

// RandomBytes returns n random bytes encoded as unpadded base64url.
func RandomBytes(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// RandomCredential returns a 32-byte (43-char) unpadded base64url credential.
func RandomCredential() (string, error) {
	return RandomBytes(CredentialBytes)
}

// RandomPassword returns a 24-byte (32-char) unpadded base64url password.
func RandomPassword() (string, error) {
	return RandomBytes(PasswordBytes)
}

// MintOpaqueToken returns a commissioned bearer token ("qits_tok_<43 chars>").
func MintOpaqueToken() (string, error) {
	tail, err := RandomCredential()
	if err != nil {
		return "", err
	}
	return TokenValuePrefix + tail, nil
}

// HashSecret returns "sha-256:<unpadded base64url of SHA-256(plaintext)>".
func HashSecret(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return SecretHashPrefix + base64.RawURLEncoding.EncodeToString(sum[:])
}

// MatchSecret checks candidate against stored ("sha-256:...") in constant time.
func MatchSecret(stored, candidate string) bool {
	if stored == "" || candidate == "" || !strings.HasPrefix(stored, SecretHashPrefix) {
		return false
	}
	computed := HashSecret(candidate)
	return subtle.ConstantTimeCompare([]byte(stored), []byte(computed)) == 1
}

// HashPassword produces "bcrypt:$2a$10$..." matching Java BcryptUtil.bcryptHash.
func HashPassword(password string) (string, error) {
	if password == "" {
		return "", errors.New("password must not be empty")
	}
	raw, err := bcrypt.GenerateFromPassword([]byte(password), BcryptCost)
	if err != nil {
		return "", err
	}
	return PasswordHashPrefix + string(raw), nil
}

// VerifyPassword checks candidate against "bcrypt:..." stored in idp_user.password_hash.
func VerifyPassword(stored, candidate string) bool {
	if stored == "" || candidate == "" || !strings.HasPrefix(stored, PasswordHashPrefix) {
		return false
	}
	raw := strings.TrimPrefix(stored, PasswordHashPrefix)
	return bcrypt.CompareHashAndPassword([]byte(raw), []byte(candidate)) == nil
}

// VerifyPKCES256 checks BASE64URL_NOPAD(SHA-256(verifier)) == challenge in constant time.
func VerifyPKCES256(verifier, challenge string) bool {
	if verifier == "" || challenge == "" {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
}

// GenerateRSAKey creates a new RSA keypair and random 16-byte base64url kid.
func GenerateRSAKey(bits int) (kid string, priv *rsa.PrivateKey, privPEM, pubPEM string, err error) {
	if bits < 2048 {
		bits = 2048
	}
	priv, err = rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return "", nil, "", "", err
	}
	kid, err = RandomBytes(16)
	if err != nil {
		return "", nil, "", "", err
	}
	privPEM, err = MarshalPKCS8PrivateKeyPEM(priv)
	if err != nil {
		return "", nil, "", "", err
	}
	pubPEM, err = MarshalPKIXPublicKeyPEM(&priv.PublicKey)
	if err != nil {
		return "", nil, "", "", err
	}
	return kid, priv, privPEM, pubPEM, nil
}

// MarshalPKCS8PrivateKeyPEM encodes an RSA private key as PKCS#8 PEM ("PRIVATE KEY").
func MarshalPKCS8PrivateKeyPEM(priv *rsa.PrivateKey) (string, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

// MarshalPKIXPublicKeyPEM encodes an RSA public key as X.509 SPKI PEM ("PUBLIC KEY").
func MarshalPKIXPublicKeyPEM(pub *rsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

// ParsePKCS8PrivateKeyPEM parses PKCS#8 (or PKCS#1 fallback) PEM into *rsa.PrivateKey.
func ParsePKCS8PrivateKeyPEM(raw string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(raw))
	if block == nil {
		return nil, errors.New("no PEM block found in private key")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rsaKey, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("expected RSA private key, got %T", key)
		}
		return rsaKey, nil
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

// ParsePKIXPublicKeyPEM parses X.509 SPKI PEM into *rsa.PublicKey.
func ParsePKIXPublicKeyPEM(raw string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(raw))
	if block == nil {
		return nil, errors.New("no PEM block found in public key")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("expected RSA public key, got %T", pub)
	}
	return rsaPub, nil
}

// RSAJWK represents a single RS256 public key in the JWKS response.
type RSAJWK struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// PublicKeyToJWK converts an RSA public key to its JWKS entry.
func PublicKeyToJWK(kid, alg string, pub *rsa.PublicKey) RSAJWK {
	eBytes := big.NewInt(int64(pub.E)).Bytes()
	return RSAJWK{
		Kty: "RSA",
		Use: "sig",
		Alg: alg,
		Kid: kid,
		N:   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(eBytes),
	}
}
