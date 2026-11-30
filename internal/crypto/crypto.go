package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	// MagicLinkMaxAge is the strict 24-hour validity window for comment verification links.
	MagicLinkMaxAge = 24 * time.Hour

	// ModerationLinkMaxAge is the 7-day validity window for owner approve/reject/hide links.
	ModerationLinkMaxAge = 7 * 24 * time.Hour

	p256CoordSize = 32
	p256SigSize   = 64
)

var (
	ErrInvalidToken     = errors.New("invalid token")
	ErrInvalidSignature = errors.New("invalid signature")
	ErrExpiredToken     = errors.New("token expired")
	ErrSiteMismatch     = errors.New("site mismatch")
	ErrTimestampSkew    = errors.New("timestamp out of range")
)

// BuildTokenClaims represents the payload embedded into a blog's HTML at Hugo build time.
type BuildTokenClaims struct {
	Version int    `json:"v"`
	Site    string `json:"site"`
	Issued  int64  `json:"iat"`
	Nonce   string `json:"nonce"`
}

// MagicTokenClaims represents the payload inside a 24-hour email verification link.
type MagicTokenClaims struct {
	Version   int    `json:"v"`
	CommentID string `json:"cid"`
	Site      string `json:"site"`
	Issued    int64  `json:"iat"`
	Expires   int64  `json:"exp"`
	Nonce     string `json:"nonce"`
}

// ModerationTokenClaims represents a signed owner action link (approve, reject, or hide).
type ModerationTokenClaims struct {
	Version   int    `json:"v"`
	Purpose   string `json:"p"`
	Action    string `json:"act"`
	CommentID string `json:"cid"`
	Site      string `json:"site"`
	Issued    int64  `json:"iat"`
	Expires   int64  `json:"exp"`
	Nonce     string `json:"nonce"`
}

// GenerateECKeypair creates a new ECDSA P-256 keypair encoded as PKCS#8 private PEM and PKIX public PEM.
func GenerateECKeypair() (privPEM []byte, pubPEM []byte, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate P-256 key: %w", err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal private key: %w", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal public key: %w", err)
	}
	privPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	pubPEM = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	return privPEM, pubPEM, nil
}

// LoadPrivateKey reads an ECDSA P-256 private key (PKCS#8 or SEC 1) from disk.
func LoadPrivateKey(path string) (*ecdsa.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParsePrivateKeyPEM(raw)
}

// ParsePrivateKeyPEM parses an ECDSA P-256 private key from PEM bytes.
func ParsePrivateKeyPEM(raw []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("no PEM block found in private key")
	}
	var key any
	var err error
	switch block.Type {
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			key, err = x509.ParseECPrivateKey(block.Bytes)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("parse EC private key: %w", err)
	}
	ecKey, ok := key.(*ecdsa.PrivateKey)
	if !ok || ecKey.Curve != elliptic.P256() {
		return nil, errors.New("private key must be ECDSA P-256")
	}
	return ecKey, nil
}

// LoadPublicKey reads an ECDSA P-256 public key (PKIX PEM) from disk.
func LoadPublicKey(path string) (*ecdsa.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParsePublicKeyPEM(raw)
}

// ParsePublicKeyPEM parses an ECDSA P-256 public key from PEM bytes.
func ParsePublicKeyPEM(raw []byte) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("no PEM block found in public key")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse EC public key: %w", err)
	}
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok || ecPub.Curve != elliptic.P256() {
		return nil, errors.New("public key must be ECDSA P-256")
	}
	return ecPub, nil
}

// RandomHex generates n random bytes encoded as lowercase hex.
func RandomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// SignBuildToken creates an ECDSA P-256 signed build token for a blog render.
func SignBuildToken(site string, priv *ecdsa.PrivateKey, now time.Time) (string, BuildTokenClaims, error) {
	if site == "" {
		return "", BuildTokenClaims{}, errors.New("site is required")
	}
	nonce, err := RandomHex(16)
	if err != nil {
		return "", BuildTokenClaims{}, err
	}
	claims := BuildTokenClaims{
		Version: 1,
		Site:    site,
		Issued:  now.UTC().Unix(),
		Nonce:   nonce,
	}
	tok, err := signCompact(claims, priv)
	return tok, claims, err
}

// VerifyBuildToken validates the ECDSA P-256 signature, site binding, and optional maxAge of a build token.
func VerifyBuildToken(token string, pub *ecdsa.PublicKey, expectedSite string, maxAge time.Duration, now time.Time) (BuildTokenClaims, error) {
	var claims BuildTokenClaims
	if err := verifyCompact(token, pub, &claims); err != nil {
		return claims, err
	}
	if claims.Version != 1 || claims.Site == "" || claims.Issued <= 0 || len(claims.Nonce) < 16 {
		return claims, ErrInvalidToken
	}
	if expectedSite != "" && claims.Site != expectedSite {
		return claims, ErrSiteMismatch
	}
	nowUnix := now.UTC().Unix()
	if claims.Issued > nowUnix+300 {
		return claims, ErrTimestampSkew
	}
	if maxAge > 0 && now.UTC().Sub(time.Unix(claims.Issued, 0)) > maxAge {
		return claims, ErrExpiredToken
	}
	return claims, nil
}

// SignMagicToken signs a 24-hour magic-link token with the server's EC P-256 key.
func SignMagicToken(commentID, site string, priv *ecdsa.PrivateKey, now time.Time) (string, MagicTokenClaims, error) {
	nonce, err := RandomHex(16)
	if err != nil {
		return "", MagicTokenClaims{}, err
	}
	iat := now.UTC().Unix()
	claims := MagicTokenClaims{
		Version:   1,
		CommentID: commentID,
		Site:      site,
		Issued:    iat,
		Expires:   iat + int64(MagicLinkMaxAge.Seconds()),
		Nonce:     nonce,
	}
	tok, err := signCompact(claims, priv)
	return tok, claims, err
}

// VerifyMagicToken verifies a magic-link token signature and ensures it is no older than 24 hours.
func VerifyMagicToken(token string, pub *ecdsa.PublicKey, now time.Time) (MagicTokenClaims, error) {
	var claims MagicTokenClaims
	if err := verifyCompact(token, pub, &claims); err != nil {
		return claims, err
	}
	if claims.Version != 1 || claims.CommentID == "" || claims.Site == "" || claims.Issued <= 0 || claims.Expires <= claims.Issued {
		return claims, ErrInvalidToken
	}
	nowUnix := now.UTC().Unix()
	if claims.Issued > nowUnix+60 {
		return claims, ErrTimestampSkew
	}
	if nowUnix > claims.Expires || nowUnix-claims.Issued > int64(MagicLinkMaxAge.Seconds()) {
		return claims, ErrExpiredToken
	}
	return claims, nil
}

// SignModerationToken signs an owner approve/reject/hide action link valid for 7 days.
func SignModerationToken(action, commentID, site string, priv *ecdsa.PrivateKey, now time.Time) (string, ModerationTokenClaims, error) {
	if action != "approve" && action != "reject" && action != "hide" {
		return "", ModerationTokenClaims{}, errors.New("invalid moderation action")
	}
	nonce, err := RandomHex(16)
	if err != nil {
		return "", ModerationTokenClaims{}, err
	}
	iat := now.UTC().Unix()
	claims := ModerationTokenClaims{
		Version:   1,
		Purpose:   "mod",
		Action:    action,
		CommentID: commentID,
		Site:      site,
		Issued:    iat,
		Expires:   iat + int64(ModerationLinkMaxAge.Seconds()),
		Nonce:     nonce,
	}
	tok, err := signCompact(claims, priv)
	return tok, claims, err
}

// VerifyModerationToken verifies an owner moderation token and its 7-day validity window.
func VerifyModerationToken(token string, pub *ecdsa.PublicKey, now time.Time) (ModerationTokenClaims, error) {
	var claims ModerationTokenClaims
	if err := verifyCompact(token, pub, &claims); err != nil {
		return claims, err
	}
	if claims.Version != 1 || claims.Purpose != "mod" || claims.CommentID == "" || claims.Site == "" {
		return claims, ErrInvalidToken
	}
	if claims.Action != "approve" && claims.Action != "reject" && claims.Action != "hide" {
		return claims, ErrInvalidToken
	}
	nowUnix := now.UTC().Unix()
	if claims.Issued > nowUnix+60 {
		return claims, ErrTimestampSkew
	}
	if nowUnix > claims.Expires || nowUnix-claims.Issued > int64(ModerationLinkMaxAge.Seconds()) {
		return claims, ErrExpiredToken
	}
	return claims, nil
}

// SignRequest computes the dynamic per-request HMAC-SHA256 signature using the build token as key.
// Browser Web Crypto computes the exact same canonical string:
//   - GET:  "GET\n<site>\n<post>\n<ts>\n<nonce>"
//   - POST: "POST\n<site>\n<post>\n<ts>\n<nonce>\n<sha256_hex(body)>"
func SignRequest(buildToken, method, site, post string, ts int64, nonce string, body []byte) string {
	canonical := canonicalRequestString(method, site, post, ts, nonce, body)
	mac := hmac.New(sha256.New, []byte(buildToken))
	mac.Write([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// VerifyRequest verifies the dynamic per-request HMAC-SHA256 signature and timestamp freshness.
func VerifyRequest(buildToken, method, site, post string, ts int64, nonce string, body []byte, sig string, now time.Time, maxSkew time.Duration) error {
	if nonce == "" || len(nonce) < 16 || len(nonce) > 128 || sig == "" {
		return ErrInvalidSignature
	}
	skew := now.UTC().Sub(time.Unix(ts, 0))
	if skew < 0 {
		skew = -skew
	}
	if skew > maxSkew {
		return ErrTimestampSkew
	}
	expected := SignRequest(buildToken, method, site, post, ts, nonce, body)
	if !hmac.Equal([]byte(expected), []byte(sig)) {
		return ErrInvalidSignature
	}
	return nil
}

// HashEmail returns the lowercase SHA-256 hex digest of a normalized email address.
func HashEmail(email string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(email))))
	return hex.EncodeToString(sum[:])
}

func canonicalRequestString(method, site, post string, ts int64, nonce string, body []byte) string {
	base := strings.ToUpper(method) + "\n" + site + "\n" + post + "\n" + strconv.FormatInt(ts, 10) + "\n" + nonce
	if strings.EqualFold(method, "POST") {
		sum := sha256.Sum256(body)
		base += "\n" + hex.EncodeToString(sum[:])
	}
	return base
}

func signCompact(claims any, priv *ecdsa.PrivateKey) (string, error) {
	raw, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(raw)
	digest := sha256.Sum256([]byte(payloadB64))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, p256SigSize)
	r.FillBytes(sig[:p256CoordSize])
	s.FillBytes(sig[p256CoordSize:])
	return payloadB64 + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func verifyCompact(token string, pub *ecdsa.PublicKey, out any) error {
	parts := strings.Split(token, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return ErrInvalidToken
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(sigBytes) != p256SigSize {
		return ErrInvalidSignature
	}
	r := new(big.Int).SetBytes(sigBytes[:p256CoordSize])
	s := new(big.Int).SetBytes(sigBytes[p256CoordSize:])
	digest := sha256.Sum256([]byte(parts[0]))
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return ErrInvalidSignature
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return ErrInvalidToken
	}
	if err := json.Unmarshal(payload, out); err != nil {
		return ErrInvalidToken
	}
	return nil
}
