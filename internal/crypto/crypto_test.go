package crypto

import (
	"errors"
	"testing"
	"time"
)

func TestBuildTokenSignAndVerify(t *testing.T) {
	privPEM, pubPEM, err := GenerateECKeypair()
	if err != nil {
		t.Fatalf("GenerateECKeypair: %v", err)
	}
	priv, err := ParsePrivateKeyPEM(privPEM)
	if err != nil {
		t.Fatalf("ParsePrivateKeyPEM: %v", err)
	}
	pub, err := ParsePublicKeyPEM(pubPEM)
	if err != nil {
		t.Fatalf("ParsePublicKeyPEM: %v", err)
	}

	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	tok, claims, err := SignBuildToken("ai", priv, now)
	if err != nil {
		t.Fatalf("SignBuildToken: %v", err)
	}
	if claims.Site != "ai" || claims.Issued != now.Unix() {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	got, err := VerifyBuildToken(tok, pub, "ai", 24*time.Hour, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("VerifyBuildToken valid: %v", err)
	}
	if got.Site != "ai" || got.Nonce != claims.Nonce {
		t.Fatalf("verified claims mismatch: %+v", got)
	}

	// Wrong site
	if _, err := VerifyBuildToken(tok, pub, "kcna", 0, now); !errors.Is(err, ErrSiteMismatch) {
		t.Fatalf("expected ErrSiteMismatch, got %v", err)
	}

	// Expired against maxAge
	if _, err := VerifyBuildToken(tok, pub, "ai", time.Hour, now.Add(2*time.Hour)); !errors.Is(err, ErrExpiredToken) {
		t.Fatalf("expected ErrExpiredToken, got %v", err)
	}

	// Wrong public key
	_, otherPubPEM, _ := GenerateECKeypair()
	otherPub, _ := ParsePublicKeyPEM(otherPubPEM)
	if _, err := VerifyBuildToken(tok, otherPub, "ai", 0, now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature with wrong key, got %v", err)
	}
}

func TestMagicToken24HourWindow(t *testing.T) {
	privPEM, pubPEM, _ := GenerateECKeypair()
	priv, _ := ParsePrivateKeyPEM(privPEM)
	pub, _ := ParsePublicKeyPEM(pubPEM)

	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	tok, _, err := SignMagicToken("cid-123", "ai", priv, now)
	if err != nil {
		t.Fatalf("SignMagicToken: %v", err)
	}

	// Valid at 23h59m
	claims, err := VerifyMagicToken(tok, pub, now.Add(23*time.Hour+59*time.Minute))
	if err != nil {
		t.Fatalf("expected valid within 24h, got %v", err)
	}
	if claims.CommentID != "cid-123" || claims.Site != "ai" {
		t.Fatalf("unexpected magic claims: %+v", claims)
	}

	// Expired at 24h + 1s
	if _, err := VerifyMagicToken(tok, pub, now.Add(24*time.Hour+time.Second)); !errors.Is(err, ErrExpiredToken) {
		t.Fatalf("expected ErrExpiredToken after 24h, got %v", err)
	}
}

func TestDynamicRequestSignature(t *testing.T) {
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	tok := "sample.buildtoken"
	nonce := "0123456789abcdef0123456789abcdef"
	body := []byte(`{"site":"ai","body":"hello"}`)

	getSig := SignRequest(tok, "GET", "ai", "/posts/hello/", now.Unix(), nonce, nil)
	if err := VerifyRequest(tok, "GET", "ai", "/posts/hello/", now.Unix(), nonce, nil, getSig, now.Add(30*time.Second), 2*time.Minute); err != nil {
		t.Fatalf("VerifyRequest GET valid: %v", err)
	}
	if err := VerifyRequest(tok, "GET", "ai", "/posts/other/", now.Unix(), nonce, nil, getSig, now, 2*time.Minute); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on different post, got %v", err)
	}
	if err := VerifyRequest(tok, "GET", "ai", "/posts/hello/", now.Unix(), nonce, nil, getSig, now.Add(5*time.Minute), 2*time.Minute); !errors.Is(err, ErrTimestampSkew) {
		t.Fatalf("expected ErrTimestampSkew, got %v", err)
	}

	postSig := SignRequest(tok, "POST", "ai", "/posts/hello/", now.Unix(), nonce, body)
	if err := VerifyRequest(tok, "POST", "ai", "/posts/hello/", now.Unix(), nonce, body, postSig, now, 2*time.Minute); err != nil {
		t.Fatalf("VerifyRequest POST valid: %v", err)
	}
	if err := VerifyRequest(tok, "POST", "ai", "/posts/hello/", now.Unix(), nonce, []byte(`{"tampered":true}`), postSig, now, 2*time.Minute); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on tampered body, got %v", err)
	}
}
