package server_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ondrej-li/comments/internal/config"
	ccrypto "github.com/ondrej-li/comments/internal/crypto"
	"github.com/ondrej-li/comments/internal/mailer"
	"github.com/ondrej-li/comments/internal/server"
	"github.com/ondrej-li/comments/internal/store"
)

type mockMailer struct {
	mu   sync.Mutex
	sent []mailer.MagicLinkEmail
}

func (m *mockMailer) SendMagicLink(_ context.Context, msg mailer.MagicLinkEmail) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, msg)
	return nil
}

func (m *mockMailer) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sent)
}

func (m *mockMailer) last() mailer.MagicLinkEmail {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sent[len(m.sent)-1]
}

type testEnv struct {
	srv      *server.Server
	aiPriv   *ecdsa.PrivateKey
	kcnaPriv *ecdsa.PrivateKey
	mailer   *mockMailer
	now      time.Time
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()

	aiPrivPEM, aiPubPEM, err := ccrypto.GenerateECKeypair()
	if err != nil {
		t.Fatal(err)
	}
	aiPriv, _ := ccrypto.ParsePrivateKeyPEM(aiPrivPEM)
	aiPub, _ := ccrypto.ParsePublicKeyPEM(aiPubPEM)

	kcnaPrivPEM, kcnaPubPEM, err := ccrypto.GenerateECKeypair()
	if err != nil {
		t.Fatal(err)
	}
	kcnaPriv, _ := ccrypto.ParsePrivateKeyPEM(kcnaPrivPEM)
	kcnaPub, _ := ccrypto.ParsePublicKeyPEM(kcnaPubPEM)

	magicPrivPEM, _, err := ccrypto.GenerateECKeypair()
	if err != nil {
		t.Fatal(err)
	}
	magicPriv, _ := ccrypto.ParsePrivateKeyPEM(magicPrivPEM)

	cfg := &config.Config{
		Server: config.ServerConfig{
			Listen:       "127.0.0.1:0",
			PublicURL:    "https://comments.ondralinek.cz",
			DBPath:       filepath.Join(t.TempDir(), "comments.db"),
			MagicKeyFile: "in-memory",
			TrustProxy:   true,
			MaxSkewSec:   120,
		},
		RateLimit: config.RateLimitConfig{
			GetPerMinute:       60,
			GetBurst:           3,
			PostPer10Min:       5,
			PostBurst:          5,
			VerifyPerMinute:    30,
			VerifyBurst:        10,
			EmailCooldownPerHr: 3,
			EmailCooldownBurst: 3,
		},
		Sites: map[string]config.SiteConfig{
			"ai": {
				Name:        "AI — Ondra Linek",
				Origin:      "https://ai.ondralinek.cz",
				PubKey:      aiPub,
				DefaultLang: "en",
				FromEmail:   "comments@ondralinek.cz",
			},
			"kcna": {
				Name:        "Novinky z KLDR",
				Origin:      "https://kcna.ondralinek.cz",
				PubKey:      kcnaPub,
				DefaultLang: "cs",
				FromEmail:   "comments@ondralinek.cz",
			},
		},
	}
	if err := cfg.ApplyDefaultsAndValidate(); err != nil {
		t.Fatalf("ApplyDefaultsAndValidate: %v", err)
	}

	st, err := store.Open(cfg.Server.DBPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	env := &testEnv{
		aiPriv:   aiPriv,
		kcnaPriv: kcnaPriv,
		mailer:   &mockMailer{},
		now:      time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC),
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	env.srv = server.New(cfg, st, env.mailer, magicPriv, server.Options{
		Logger: logger,
		Now:    func() time.Time { return env.now },
	})
	return env
}

func (e *testEnv) signedGet(t *testing.T, site, origin, post, buildToken, ip string) *httptest.ResponseRecorder {
	t.Helper()
	nonce, _ := ccrypto.RandomHex(16)
	ts := e.now.Unix()
	sig := ccrypto.SignRequest(buildToken, "GET", site, post, ts, nonce, nil)
	req := httptest.NewRequest(http.MethodGet, "/v1/comments?site="+url.QueryEscape(site)+"&post="+url.QueryEscape(post), nil)
	req.RemoteAddr = ip + ":12345"
	req.Header.Set("Origin", origin)
	req.Header.Set("X-Comments-Token", buildToken)
	req.Header.Set("X-Comments-Timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("X-Comments-Nonce", nonce)
	req.Header.Set("X-Comments-Signature", sig)
	rr := httptest.NewRecorder()
	e.srv.ServeHTTP(rr, req)
	return rr
}

func (e *testEnv) signedPost(t *testing.T, origin, buildToken string, payload map[string]string, ip string) *httptest.ResponseRecorder {
	t.Helper()
	raw, _ := json.Marshal(payload)
	nonce, _ := ccrypto.RandomHex(16)
	ts := e.now.Unix()
	sig := ccrypto.SignRequest(buildToken, "POST", payload["site"], payload["post"], ts, nonce, raw)
	req := httptest.NewRequest(http.MethodPost, "/v1/comments", bytes.NewReader(raw))
	req.RemoteAddr = ip + ":12345"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", origin)
	req.Header.Set("X-Comments-Token", buildToken)
	req.Header.Set("X-Comments-Timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("X-Comments-Nonce", nonce)
	req.Header.Set("X-Comments-Signature", sig)
	rr := httptest.NewRecorder()
	e.srv.ServeHTTP(rr, req)
	return rr
}

func TestEndToEndCommentLifecycle(t *testing.T) {
	env := newTestEnv(t)
	aiToken, _, err := ccrypto.SignBuildToken("ai", env.aiPriv, env.now)
	if err != nil {
		t.Fatal(err)
	}

	postPath := "/posts/end-of-encryption/"

	// 1. Initial GET returns empty comment list.
	rr := env.signedGet(t, "ai", "https://ai.ondralinek.cz", postPath, aiToken, "198.51.100.10")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	var list struct {
		Comments []map[string]string `json:"comments"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Comments) != 0 {
		t.Fatalf("expected 0 comments initially, got %d", len(list.Comments))
	}

	// 2. Submit valid comment -> 200 OK + email sent with magic link.
	rr = env.signedPost(t, "https://ai.ondralinek.cz", aiToken, map[string]string{
		"site":     "ai",
		"post":     postPath,
		"post_url": "https://ai.ondralinek.cz" + postPath,
		"lang":     "en",
		"author":   "Ada Lovelace",
		"email":    "ada@example.com",
		"body":     "Thought-provoking essay on RSA and EC.",
		"website":  "",
	}, "198.51.100.10")
	if rr.Code != http.StatusOK {
		t.Fatalf("POST expected 200, got %d", rr.Code)
	}
	if env.mailer.count() != 1 {
		t.Fatalf("expected 1 verification email, got %d", env.mailer.count())
	}

	// 3. Before clicking magic link, comment is NOT published yet.
	rr = env.signedGet(t, "ai", "https://ai.ondralinek.cz", postPath, aiToken, "198.51.100.11")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET expected 200, got %d", rr.Code)
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &list)
	if len(list.Comments) != 0 {
		t.Fatalf("pending comment should not be public before verification")
	}

	// 4. Click magic link -> comment published + clean HTML response.
	link := env.mailer.last().MagicLink
	u, err := url.Parse(link)
	if err != nil {
		t.Fatalf("invalid magic link %q: %v", link, err)
	}
	vReq := httptest.NewRequest(http.MethodGet, u.RequestURI(), nil)
	vReq.RemoteAddr = "198.51.100.10:55555"
	vRR := httptest.NewRecorder()
	env.srv.ServeHTTP(vRR, vReq)
	if vRR.Code != http.StatusOK {
		t.Fatalf("verify expected 200, got %d: %s", vRR.Code, vRR.Body.String())
	}
	if !strings.Contains(vRR.Body.String(), "Your comment is now live") {
		t.Fatalf("unexpected verify page body: %s", vRR.Body.String())
	}
	if got := vRR.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("expected Referrer-Policy no-referrer, got %q", got)
	}

	// 5. Clicking the same magic link a second time returns 410 Gone (single-use).
	vRR2 := httptest.NewRecorder()
	env.srv.ServeHTTP(vRR2, vReq)
	if vRR2.Code != http.StatusGone {
		t.Fatalf("second verify expected 410, got %d", vRR2.Code)
	}

	// 6. GET now returns the published comment (without leaking email).
	rr = env.signedGet(t, "ai", "https://ai.ondralinek.cz", postPath, aiToken, "198.51.100.12")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET after verify expected 200, got %d", rr.Code)
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &list)
	if len(list.Comments) != 1 || list.Comments[0]["author"] != "Ada Lovelace" {
		t.Fatalf("expected published comment, got %+v", list.Comments)
	}
	if strings.Contains(rr.Body.String(), "ada@example.com") {
		t.Fatalf("email address leaked in public comment response")
	}
}

func TestInvalidPostAlwaysReturns200AndDropsSilently(t *testing.T) {
	env := newTestEnv(t)
	aiToken, _, _ := ccrypto.SignBuildToken("ai", env.aiPriv, env.now)
	kcnaToken, _, _ := ccrypto.SignBuildToken("kcna", env.kcnaPriv, env.now)

	cases := []struct {
		name  string
		token string
		body  map[string]string
		badSig bool
	}{
		{
			name:  "wrong blog EC key (kcna token for ai)",
			token: kcnaToken,
			body: map[string]string{
				"site": "ai", "post": "/posts/a/", "author": "Bot", "email": "bot@example.com", "body": "spam",
			},
		},
		{
			name:  "tampered signature",
			token: aiToken,
			badSig: true,
			body: map[string]string{
				"site": "ai", "post": "/posts/a/", "author": "Bot", "email": "bot@example.com", "body": "spam",
			},
		},
		{
			name:  "filled honeypot",
			token: aiToken,
			body: map[string]string{
				"site": "ai", "post": "/posts/a/", "author": "Bot", "email": "bot@example.com", "body": "spam", "website": "https://spam.example",
			},
		},
		{
			name:  "invalid email",
			token: aiToken,
			body: map[string]string{
				"site": "ai", "post": "/posts/a/", "author": "User", "email": "not-an-email", "body": "hello world",
			},
		},
		{
			name:  "unknown site",
			token: aiToken,
			body: map[string]string{
				"site": "nonexistent", "post": "/posts/a/", "author": "User", "email": "u@example.com", "body": "hello world",
			},
		},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(tc.body)
			nonce, _ := ccrypto.RandomHex(16)
			ts := env.now.Unix()
			sig := ccrypto.SignRequest(tc.token, "POST", tc.body["site"], tc.body["post"], ts, nonce, raw)
			if tc.badSig {
				sig = "invalid-signature-value"
			}
			req := httptest.NewRequest(http.MethodPost, "/v1/comments", bytes.NewReader(raw))
			req.RemoteAddr = "203.0.113." + strconv.Itoa(i+1) + ":4444"
			req.Header.Set("Origin", "https://ai.ondralinek.cz")
			req.Header.Set("X-Comments-Token", tc.token)
			req.Header.Set("X-Comments-Timestamp", strconv.FormatInt(ts, 10))
			req.Header.Set("X-Comments-Nonce", nonce)
			req.Header.Set("X-Comments-Signature", sig)

			rr := httptest.NewRecorder()
			env.srv.ServeHTTP(rr, req)
			if rr.Code != http.StatusOK {
				t.Fatalf("expected HTTP 200 on invalid POST, got %d", rr.Code)
			}
		})
	}

	if env.mailer.count() != 0 {
		t.Fatalf("expected 0 emails sent for invalid POST requests, got %d", env.mailer.count())
	}
}

func TestMagicLinkExpiresAfterOneDay(t *testing.T) {
	env := newTestEnv(t)
	aiToken, _, _ := ccrypto.SignBuildToken("ai", env.aiPriv, env.now)

	env.signedPost(t, "https://ai.ondralinek.cz", aiToken, map[string]string{
		"site":   "ai",
		"post":   "/posts/a/",
		"lang":   "cs",
		"author": "Karel",
		"email":  "karel@example.cz",
		"body":   "Skvělý článek!",
	}, "198.51.100.20")

	if env.mailer.count() != 1 {
		t.Fatalf("expected 1 email, got %d", env.mailer.count())
	}
	u, _ := url.Parse(env.mailer.last().MagicLink)

	// Advance clock by 24h + 1 minute.
	env.now = env.now.Add(24*time.Hour + time.Minute)
	vReq := httptest.NewRequest(http.MethodGet, u.RequestURI(), nil)
	vReq.RemoteAddr = "198.51.100.20:4444"
	vRR := httptest.NewRecorder()
	env.srv.ServeHTTP(vRR, vReq)
	if vRR.Code != http.StatusBadRequest {
		t.Fatalf("expired magic link expected 400, got %d", vRR.Code)
	}
}

func TestGetThrottlingAndReplayProtection(t *testing.T) {
	env := newTestEnv(t)
	aiToken, _, _ := ccrypto.SignBuildToken("ai", env.aiPriv, env.now)

	// Replay same nonce must fail with 401.
	nonce := "abcdef0123456789abcdef0123456789"
	ts := env.now.Unix()
	sig := ccrypto.SignRequest(aiToken, "GET", "ai", "/posts/a/", ts, nonce, nil)
	makeReq := func(ip string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/v1/comments?site=ai&post=/posts/a/", nil)
		req.RemoteAddr = ip + ":1234"
		req.Header.Set("Origin", "https://ai.ondralinek.cz")
		req.Header.Set("X-Comments-Token", aiToken)
		req.Header.Set("X-Comments-Timestamp", strconv.FormatInt(ts, 10))
		req.Header.Set("X-Comments-Nonce", nonce)
		req.Header.Set("X-Comments-Signature", sig)
		rr := httptest.NewRecorder()
		env.srv.ServeHTTP(rr, req)
		return rr
	}
	if rr := makeReq("198.51.100.30"); rr.Code != http.StatusOK {
		t.Fatalf("first GET expected 200, got %d", rr.Code)
	}
	if rr := makeReq("198.51.100.31"); rr.Code != http.StatusUnauthorized {
		t.Fatalf("replayed nonce expected 401, got %d", rr.Code)
	}

	// Burst is 3 for GET; 4th request from same IP must return 429.
	ip := "198.51.100.40"
	for i := 0; i < 3; i++ {
		if rr := env.signedGet(t, "ai", "https://ai.ondralinek.cz", "/posts/a/", aiToken, ip); rr.Code != http.StatusOK {
			t.Fatalf("request %d expected 200, got %d", i+1, rr.Code)
		}
	}
	if rr := env.signedGet(t, "ai", "https://ai.ondralinek.cz", "/posts/a/", aiToken, ip); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("4th burst request expected 429, got %d", rr.Code)
	}
}
