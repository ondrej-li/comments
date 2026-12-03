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
	"github.com/ondrej-li/comments/internal/pow"
	"github.com/ondrej-li/comments/internal/server"
	"github.com/ondrej-li/comments/internal/store"
)

type mockMailer struct {
	mu          sync.Mutex
	magicLinks  []mailer.MagicLinkEmail
	escalations []mailer.EscalationEmail
	notices     []mailer.PublishedNoticeEmail
}

func (m *mockMailer) SendMagicLink(_ context.Context, msg mailer.MagicLinkEmail) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.magicLinks = append(m.magicLinks, msg)
	return nil
}

func (m *mockMailer) SendEscalation(_ context.Context, msg mailer.EscalationEmail) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.escalations = append(m.escalations, msg)
	return nil
}

func (m *mockMailer) SendPublishedNotice(_ context.Context, msg mailer.PublishedNoticeEmail) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.notices = append(m.notices, msg)
	return nil
}

func (m *mockMailer) magicCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.magicLinks)
}

func (m *mockMailer) lastMagic() mailer.MagicLinkEmail {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.magicLinks[len(m.magicLinks)-1]
}

type testEnv struct {
	cfg       *config.Config
	srv       *server.Server
	store     *store.Store
	aiPriv    *ecdsa.PrivateKey
	kcnaPriv  *ecdsa.PrivateKey
	magicPriv *ecdsa.PrivateKey
	mailer    *mockMailer
	now       time.Time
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
				EmailTheme:  "dprk",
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
		cfg:       cfg,
		store:     st,
		aiPriv:    aiPriv,
		kcnaPriv:  kcnaPriv,
		magicPriv: magicPriv,
		mailer:    &mockMailer{},
		now:       time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC),
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	env.srv = server.New(cfg, st, env.mailer, magicPriv, server.Options{
		Logger: logger,
		Now:    func() time.Time { return env.now },
	})
	return env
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

func TestEndToEndStaticModerationLifecycle(t *testing.T) {
	env := newTestEnv(t)
	aiToken, _, err := ccrypto.SignBuildToken("ai", env.aiPriv, env.now)
	if err != nil {
		t.Fatal(err)
	}
	postPath := "/posts/end-of-encryption/"

	// 1. Dynamic GET /v1/comments is removed (405 Method Not Allowed).
	getReq := httptest.NewRequest(http.MethodGet, "/v1/comments?site=ai&post="+url.QueryEscape(postPath), nil)
	getRR := httptest.NewRecorder()
	env.srv.ServeHTTP(getRR, getReq)
	if getRR.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on removed GET /v1/comments, got %d", getRR.Code)
	}

	// 2. Submit valid comment -> 200 OK + verification email sent.
	rr := env.signedPost(t, "https://ai.ondralinek.cz", aiToken, map[string]string{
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
	if env.mailer.magicCount() != 1 {
		t.Fatalf("expected 1 verification email, got %d", env.mailer.magicCount())
	}

	// 3. Click verification link -> transitions pending -> verified (NOT published yet!).
	u, err := url.Parse(env.mailer.lastMagic().MagicLink)
	if err != nil {
		t.Fatal(err)
	}
	vReq := httptest.NewRequest(http.MethodGet, u.RequestURI(), nil)
	vReq.RemoteAddr = "198.51.100.10:55555"
	vRR := httptest.NewRecorder()
	env.srv.ServeHTTP(vRR, vReq)
	if vRR.Code != http.StatusOK {
		t.Fatalf("verify expected 200, got %d: %s", vRR.Code, vRR.Body.String())
	}
	if !strings.Contains(vRR.Body.String(), "within a few minutes after an automated check") {
		t.Fatalf("unexpected verify message: %s", vRR.Body.String())
	}
	if got := vRR.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("expected Referrer-Policy no-referrer, got %q", got)
	}

	// Second click -> 410 Gone (single-use).
	vRR2 := httptest.NewRecorder()
	env.srv.ServeHTTP(vRR2, vReq)
	if vRR2.Code != http.StatusGone {
		t.Fatalf("second verify expected 410, got %d", vRR2.Code)
	}

	// Before moderation completes, static export has 0 published comments.
	exported, _, err := env.store.ExportPublishedBySite(context.Background(), "ai")
	if err != nil {
		t.Fatal(err)
	}
	if len(exported[postPath]) != 0 {
		t.Fatalf("verified comment must not be exported before moderation approval")
	}

	// 4. Moderation queue contains the verified comment.
	queue, err := env.store.ListVerified(context.Background(), 10)
	if err != nil || len(queue) != 1 {
		t.Fatalf("expected 1 verified comment in queue, got %d (%v)", len(queue), err)
	}
	cid := queue[0].ID

	// 5. Simulate moderator approval -> now appears in static export!
	if _, err := env.store.ApplyModeration(context.Background(), cid, "ai", store.StatusPublished, "clean discussion", env.now.Add(time.Minute), store.StatusVerified); err != nil {
		t.Fatalf("ApplyModeration approve: %v", err)
	}
	exported, rev1, err := env.store.ExportPublishedBySite(context.Background(), "ai")
	if err != nil || len(exported[postPath]) != 1 || exported[postPath][0].Author != "Ada Lovelace" || rev1 == 0 {
		t.Fatalf("unexpected export after approval: %+v rev=%d err=%v", exported, rev1, err)
	}

	// 6. Owner one-click Hide link removes it from static export and bumps revision.
	env.now = env.now.Add(2 * time.Minute)
	hideTok, _, err := ccrypto.SignModerationToken("hide", cid, "ai", env.magicPriv, env.now)
	if err != nil {
		t.Fatal(err)
	}
	mReq := httptest.NewRequest(http.MethodGet, "/v1/moderate?token="+url.QueryEscape(hideTok), nil)
	mReq.RemoteAddr = "198.51.100.10:55555"
	mRR := httptest.NewRecorder()
	env.srv.ServeHTTP(mRR, mReq)
	if mRR.Code != http.StatusOK || !strings.Contains(mRR.Body.String(), "Comment hidden") {
		t.Fatalf("hide expected 200, got %d: %s", mRR.Code, mRR.Body.String())
	}

	exported, rev2, err := env.store.ExportPublishedBySite(context.Background(), "ai")
	if err != nil || len(exported[postPath]) != 0 || rev2 <= rev1 {
		t.Fatalf("expected empty export and bumped revision after hide: len=%d rev1=%d rev2=%d", len(exported[postPath]), rev1, rev2)
	}
}

func TestInvalidPostAlwaysReturns200AndDropsSilently(t *testing.T) {
	env := newTestEnv(t)
	aiToken, _, _ := ccrypto.SignBuildToken("ai", env.aiPriv, env.now)
	kcnaToken, _, _ := ccrypto.SignBuildToken("kcna", env.kcnaPriv, env.now)

	cases := []struct {
		name   string
		token  string
		body   map[string]string
		badSig bool
	}{
		{
			name:  "wrong blog EC key",
			token: kcnaToken,
			body:  map[string]string{"site": "ai", "post": "/posts/a/", "author": "Bot", "email": "bot@example.com", "body": "spam"},
		},
		{
			name:   "tampered signature",
			token:  aiToken,
			badSig: true,
			body:   map[string]string{"site": "ai", "post": "/posts/a/", "author": "Bot", "email": "bot@example.com", "body": "spam"},
		},
		{
			name:  "filled honeypot",
			token: aiToken,
			body:  map[string]string{"site": "ai", "post": "/posts/a/", "author": "Bot", "email": "bot@example.com", "body": "spam", "website": "https://spam.example"},
		},
		{
			name:  "invalid email",
			token: aiToken,
			body:  map[string]string{"site": "ai", "post": "/posts/a/", "author": "User", "email": "not-an-email", "body": "hello world"},
		},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(tc.body)
			nonce, _ := ccrypto.RandomHex(16)
			ts := env.now.Unix()
			sig := ccrypto.SignRequest(tc.token, "POST", tc.body["site"], tc.body["post"], ts, nonce, raw)
			if tc.badSig {
				sig = "invalid-signature"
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
	if env.mailer.magicCount() != 0 {
		t.Fatalf("expected 0 emails sent for invalid POST requests, got %d", env.mailer.magicCount())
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

	if env.mailer.magicCount() != 1 {
		t.Fatalf("expected 1 email, got %d", env.mailer.magicCount())
	}
	u, _ := url.Parse(env.mailer.lastMagic().MagicLink)

	env.now = env.now.Add(24*time.Hour + time.Minute)
	vReq := httptest.NewRequest(http.MethodGet, u.RequestURI(), nil)
	vReq.RemoteAddr = "198.51.100.20:4444"
	vRR := httptest.NewRecorder()
	env.srv.ServeHTTP(vRR, vReq)
	if vRR.Code != http.StatusBadRequest {
		t.Fatalf("expired magic link expected 400, got %d", vRR.Code)
	}
}

func TestKCNADPRKMagicLinkAndVerifyPage(t *testing.T) {
	env := newTestEnv(t)
	kcnaToken, _, _ := ccrypto.SignBuildToken("kcna", env.kcnaPriv, env.now)

	rr := env.signedPost(t, "https://kcna.ondralinek.cz", kcnaToken, map[string]string{
		"site":     "kcna",
		"post":     "/2026/11/vedeni-vrchniho-vudce-v-umornem-vedru.html",
		"post_url": "https://kcna.ondralinek.cz/2026/11/vedeni-vrchniho-vudce-v-umornem-vedru.html",
		"lang":     "cs",
		"author":   "Soudruh Novák",
		"email":    "novak@example.cz",
		"body":     "Čest práci! Džuče je věčné!",
	}, "198.51.100.55")
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	if env.mailer.magicCount() != 1 {
		t.Fatalf("expected 1 email, got %d", env.mailer.magicCount())
	}
	sent := env.mailer.lastMagic()
	if sent.Theme != "dprk" {
		t.Fatalf("expected Theme=dprk, got %q", sent.Theme)
	}

	u, _ := url.Parse(sent.MagicLink)
	vReq := httptest.NewRequest(http.MethodGet, u.RequestURI(), nil)
	vReq.RemoteAddr = "198.51.100.55:4444"
	vRR := httptest.NewRecorder()
	env.srv.ServeHTTP(vRR, vReq)
	if vRR.Code != http.StatusOK {
		t.Fatalf("expected 200 on verify, got %d", vRR.Code)
	}
	if got := vRR.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("Referrer-Policy = %q, want no-referrer", got)
	}
	if strings.Contains(vRR.Header().Get("Content-Security-Policy"), "unsafe-inline") {
		t.Fatalf("CSP must not contain unsafe-inline: %q", vRR.Header().Get("Content-Security-Policy"))
	}
	html := vRR.Body.String()
	for _, want := range []string{`class="theme-dprk"`, `Čest práci, soudruhu!`, `Džuče je věčné!`, `class="flagbar"`} {
		if !strings.Contains(html, want) {
			t.Errorf("verify page missing %q:\n%s", want, html)
		}
	}
}

func TestPoWEnforcementAndCORS(t *testing.T) {
	env := newTestEnv(t)
	site := env.cfg.Sites["ai"]
	site.PoWBits = 10
	site.PoWRounds = 4
	env.cfg.Sites["ai"] = site

	// CORS preflight must advertise X-Comments-PoW.
	optReq := httptest.NewRequest(http.MethodOptions, "/v1/comments", nil)
	optReq.Header.Set("Origin", "https://ai.ondralinek.cz")
	optRR := httptest.NewRecorder()
	env.srv.ServeHTTP(optRR, optReq)
	if optRR.Code != http.StatusNoContent {
		t.Fatalf("OPTIONS status = %d, want 204", optRR.Code)
	}
	if !strings.Contains(optRR.Header().Get("Access-Control-Allow-Headers"), "X-Comments-PoW") {
		t.Fatalf("CORS Allow-Headers missing X-Comments-PoW: %q", optRR.Header().Get("Access-Control-Allow-Headers"))
	}

	aiToken, _, _ := ccrypto.SignBuildToken("ai", env.aiPriv, env.now)
	payload := map[string]string{
		"site":   "ai",
		"post":   "/posts/pow-test/",
		"lang":   "en",
		"author": "Alice",
		"email":  "alice@example.com",
		"body":   "Proof of work test comment.",
	}
	raw, _ := json.Marshal(payload)

	// 1. Missing PoW -> HTTP 200 silent drop, no email.
	nonce1, _ := ccrypto.RandomHex(16)
	ts := env.now.Unix()
	tsStr := strconv.FormatInt(ts, 10)
	sig1 := ccrypto.SignRequest(aiToken, "POST", "ai", "/posts/pow-test/", ts, nonce1, raw)
	req1 := httptest.NewRequest(http.MethodPost, "/v1/comments", bytes.NewReader(raw))
	req1.RemoteAddr = "198.51.100.70:4444"
	req1.Header.Set("Origin", "https://ai.ondralinek.cz")
	req1.Header.Set("X-Comments-Token", aiToken)
	req1.Header.Set("X-Comments-Timestamp", tsStr)
	req1.Header.Set("X-Comments-Nonce", nonce1)
	req1.Header.Set("X-Comments-Signature", sig1)
	rr1 := httptest.NewRecorder()
	env.srv.ServeHTTP(rr1, req1)
	if rr1.Code != http.StatusOK {
		t.Fatalf("missing PoW expected HTTP 200, got %d", rr1.Code)
	}
	if env.mailer.magicCount() != 0 {
		t.Fatalf("missing PoW should not send email, got %d", env.mailer.magicCount())
	}

	// 2. Invalid PoW -> HTTP 200 silent drop, no email.
	nonce2, _ := ccrypto.RandomHex(16)
	sig2 := ccrypto.SignRequest(aiToken, "POST", "ai", "/posts/pow-test/", ts, nonce2, raw)
	req2 := httptest.NewRequest(http.MethodPost, "/v1/comments", bytes.NewReader(raw))
	req2.RemoteAddr = "198.51.100.71:4444"
	req2.Header.Set("Origin", "https://ai.ondralinek.cz")
	req2.Header.Set("X-Comments-Token", aiToken)
	req2.Header.Set("X-Comments-Timestamp", tsStr)
	req2.Header.Set("X-Comments-Nonce", nonce2)
	req2.Header.Set("X-Comments-Signature", sig2)
	req2.Header.Set("X-Comments-PoW", "0,0,0,0")
	rr2 := httptest.NewRecorder()
	env.srv.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusOK {
		t.Fatalf("invalid PoW expected HTTP 200, got %d", rr2.Code)
	}
	if env.mailer.magicCount() != 0 {
		t.Fatalf("invalid PoW should not send email, got %d", env.mailer.magicCount())
	}

	// 3. Valid PoW -> accepted, magic link sent.
	nonce3, _ := ccrypto.RandomHex(16)
	sig3 := ccrypto.SignRequest(aiToken, "POST", "ai", "/posts/pow-test/", ts, nonce3, raw)
	proof := pow.Solve("ai", "/posts/pow-test/", tsStr, nonce3, pow.BodyHashHex(raw), 10, 4)
	req3 := httptest.NewRequest(http.MethodPost, "/v1/comments", bytes.NewReader(raw))
	req3.RemoteAddr = "198.51.100.72:4444"
	req3.Header.Set("Origin", "https://ai.ondralinek.cz")
	req3.Header.Set("X-Comments-Token", aiToken)
	req3.Header.Set("X-Comments-Timestamp", tsStr)
	req3.Header.Set("X-Comments-Nonce", nonce3)
	req3.Header.Set("X-Comments-Signature", sig3)
	req3.Header.Set("X-Comments-PoW", proof)
	rr3 := httptest.NewRecorder()
	env.srv.ServeHTTP(rr3, req3)
	if rr3.Code != http.StatusOK {
		t.Fatalf("valid PoW expected HTTP 200, got %d", rr3.Code)
	}
	if env.mailer.magicCount() != 1 {
		t.Fatalf("valid PoW expected 1 email sent, got %d", env.mailer.magicCount())
	}
}
