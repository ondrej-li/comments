package server

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ondrej-li/comments/internal/config"
	ccrypto "github.com/ondrej-li/comments/internal/crypto"
	"github.com/ondrej-li/comments/internal/mailer"
	"github.com/ondrej-li/comments/internal/ratelimit"
	"github.com/ondrej-li/comments/internal/store"
)

const (
	headerToken     = "X-Comments-Token"
	headerTimestamp = "X-Comments-Timestamp"
	headerNonce     = "X-Comments-Nonce"
	headerSignature = "X-Comments-Signature"

	maxPostBodyBytes = 16 * 1024
	maxAuthorRunes   = 80
	minBodyRunes     = 2
	maxBodyRunes     = 4000
	maxPostPathLen   = 256
)

// Server handles all HTTP endpoints for the generic comments service.
type Server struct {
	cfg           *config.Config
	store         *store.Store
	mailer        mailer.Sender
	magicPriv     *ecdsa.PrivateKey
	logger        *slog.Logger
	now           func() time.Time
	getLimiter    *ratelimit.Limiter
	postLimiter   *ratelimit.Limiter
	verifyLimiter *ratelimit.Limiter
	emailLimiter  *ratelimit.Limiter
	nonces        *ratelimit.NonceCache
	mux           *http.ServeMux
}

// Options configures optional dependencies (primarily for testing).
type Options struct {
	Logger *slog.Logger
	Now    func() time.Time
}

// New constructs a configured Server ready to serve HTTP requests.
func New(cfg *config.Config, st *store.Store, m mailer.Sender, magicPriv *ecdsa.PrivateKey, opts Options) *Server {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	s := &Server{
		cfg:           cfg,
		store:         st,
		mailer:        m,
		magicPriv:     magicPriv,
		logger:        logger,
		now:           nowFn,
		getLimiter:    ratelimit.NewLimiter(cfg.RateLimit.GetPerMinute/60.0, cfg.RateLimit.GetBurst),
		postLimiter:   ratelimit.NewLimiter(cfg.RateLimit.PostPer10Min/600.0, cfg.RateLimit.PostBurst),
		verifyLimiter: ratelimit.NewLimiter(cfg.RateLimit.VerifyPerMinute/60.0, cfg.RateLimit.VerifyBurst),
		emailLimiter:  ratelimit.NewLimiter(cfg.RateLimit.EmailCooldownPerHr/3600.0, cfg.RateLimit.EmailCooldownBurst),
		nonces:        ratelimit.NewNonceCache(5 * time.Minute),
		mux:           http.NewServeMux(),
	}

	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("OPTIONS /v1/comments", s.handleCommentsOptions)
	s.mux.HandleFunc("GET /v1/comments", s.handleGetComments)
	s.mux.HandleFunc("POST /v1/comments", s.handlePostComment)
	s.mux.HandleFunc("GET /v1/verify", s.handleVerify)
	s.mux.HandleFunc("GET /v1/verify.css", s.handleVerifyCSS)

	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleCommentsOptions(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if origin != "" && s.cfg.FindOrigin(origin) {
		s.writeCORSHeaders(w, origin)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.WriteHeader(http.StatusForbidden)
}

type publicComment struct {
	ID          string `json:"id"`
	Author      string `json:"author"`
	Body        string `json:"body"`
	PublishedAt string `json:"published_at"`
}

func (s *Server) handleGetComments(w http.ResponseWriter, r *http.Request) {
	now := s.now().UTC()
	siteID := strings.TrimSpace(r.URL.Query().Get("site"))
	post := strings.TrimSpace(r.URL.Query().Get("post"))

	siteCfg, ok := s.cfg.Sites[siteID]
	if !ok {
		http.Error(w, "unknown site", http.StatusUnauthorized)
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		if strings.TrimRight(origin, "/") != siteCfg.Origin {
			http.Error(w, "origin not allowed", http.StatusForbidden)
			return
		}
		s.writeCORSHeaders(w, origin)
	}

	if !isValidPostPath(post) {
		http.Error(w, "invalid post", http.StatusBadRequest)
		return
	}

	ip := s.clientIP(r)
	if !s.getLimiter.Allow(ip+":"+siteID, now) {
		w.Header().Set("Retry-After", "10")
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}

	if err := s.verifySignedRequest(r, "GET", siteCfg, post, nil, now); err != nil {
		s.logger.Info("rejected GET comments", "site", siteID, "ip", ip, "reason", err.Error())
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	items, err := s.store.ListPublished(r.Context(), siteID, post, 200)
	if err != nil {
		s.logger.Error("list comments failed", "site", siteID, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	resp := struct {
		Comments []publicComment `json:"comments"`
	}{
		Comments: make([]publicComment, 0, len(items)),
	}
	for _, c := range items {
		resp.Comments = append(resp.Comments, publicComment{
			ID:          c.ID,
			Author:      c.Author,
			Body:        c.Body,
			PublishedAt: c.PublishedAt.Format(time.RFC3339),
		})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, resp)
}

type postCommentPayload struct {
	Site    string `json:"site"`
	Post    string `json:"post"`
	PostURL string `json:"post_url"`
	Lang    string `json:"lang"`
	Author  string `json:"author"`
	Email   string `json:"email"`
	Body    string `json:"body"`
	Website string `json:"website"` // Honeypot — must stay empty.
}

// handlePostComment verifies the EC build token, dynamic signature, honeypot,
// rate limits, and fields. Regardless of validity, it ALWAYS responds HTTP 200 OK
// so invalid requests receive zero oracle feedback.
func (s *Server) handlePostComment(w http.ResponseWriter, r *http.Request) {
	now := s.now().UTC()
	if origin := r.Header.Get("Origin"); origin != "" && s.cfg.FindOrigin(origin) {
		s.writeCORSHeaders(w, origin)
	}
	w.Header().Set("Cache-Control", "no-store")

	// Always return HTTP 200 OK {"status":"ok"} at the end.
	defer func() {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}()

	ip := s.clientIP(r)
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxPostBodyBytes+1))
	if err != nil || len(rawBody) == 0 || len(rawBody) > maxPostBodyBytes {
		s.logger.Info("dropped POST comment", "ip", ip, "reason", "invalid body size")
		return
	}

	var payload postCommentPayload
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		s.logger.Info("dropped POST comment", "ip", ip, "reason", "malformed json")
		return
	}

	// Honeypot check: bots filling hidden fields are silently dropped.
	if strings.TrimSpace(payload.Website) != "" {
		s.logger.Info("dropped POST comment", "site", payload.Site, "ip", ip, "reason", "honeypot")
		return
	}

	siteCfg, ok := s.cfg.Sites[payload.Site]
	if !ok {
		s.logger.Info("dropped POST comment", "site", payload.Site, "ip", ip, "reason", "unknown site")
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" && strings.TrimRight(origin, "/") != siteCfg.Origin {
		s.logger.Info("dropped POST comment", "site", payload.Site, "ip", ip, "reason", "origin mismatch")
		return
	}

	if !s.postLimiter.Allow(ip+":"+siteCfg.ID, now) {
		s.logger.Info("dropped POST comment", "site", siteCfg.ID, "ip", ip, "reason", "ip rate limit")
		return
	}

	if !isValidPostPath(payload.Post) {
		s.logger.Info("dropped POST comment", "site", siteCfg.ID, "ip", ip, "reason", "invalid post path")
		return
	}

	if err := s.verifySignedRequest(r, "POST", siteCfg, payload.Post, rawBody, now); err != nil {
		s.logger.Info("dropped POST comment", "site", siteCfg.ID, "ip", ip, "reason", err.Error())
		return
	}

	author, ok := cleanAuthor(payload.Author)
	if !ok {
		s.logger.Info("dropped POST comment", "site", siteCfg.ID, "ip", ip, "reason", "invalid author")
		return
	}
	emailAddr, ok := cleanEmail(payload.Email)
	if !ok {
		s.logger.Info("dropped POST comment", "site", siteCfg.ID, "ip", ip, "reason", "invalid email")
		return
	}
	body, ok := cleanBody(payload.Body)
	if !ok {
		s.logger.Info("dropped POST comment", "site", siteCfg.ID, "ip", ip, "reason", "invalid body")
		return
	}
	postURL := resolvePostURL(siteCfg.Origin, payload.Post, payload.PostURL)
	lang := cleanLang(payload.Lang, siteCfg.DefaultLang)

	emailHash := ccrypto.HashEmail(emailAddr)
	if !s.emailLimiter.Allow(emailHash, now) {
		s.logger.Info("dropped POST comment", "site", siteCfg.ID, "ip", ip, "reason", "email rate limit")
		return
	}

	commentID, err := ccrypto.RandomHex(16)
	if err != nil {
		s.logger.Error("generate comment id failed", "err", err)
		return
	}

	c := store.Comment{
		ID:        commentID,
		Site:      siteCfg.ID,
		Post:      payload.Post,
		PostURL:   postURL,
		Lang:      lang,
		Author:    author,
		EmailHash: emailHash,
		Body:      body,
		Status:    "pending",
		CreatedAt: now,
	}
	if err := s.store.CreatePending(r.Context(), c); err != nil {
		s.logger.Error("store pending comment failed", "site", siteCfg.ID, "err", err)
		return
	}

	magicTok, _, err := ccrypto.SignMagicToken(commentID, siteCfg.ID, s.magicPriv, now)
	if err != nil {
		s.logger.Error("sign magic token failed", "site", siteCfg.ID, "err", err)
		return
	}
	magicLink := s.cfg.Server.PublicURL + "/v1/verify?token=" + url.QueryEscape(magicTok)

	err = s.mailer.SendMagicLink(r.Context(), mailer.MagicLinkEmail{
		From:      siteCfg.FromEmail,
		To:        emailAddr,
		SiteName:  siteCfg.Name,
		PostURL:   postURL,
		Author:    author,
		Preview:   body,
		MagicLink: magicLink,
		Lang:      lang,
	})
	if err != nil {
		s.logger.Error("send magic link email failed", "site", siteCfg.ID, "comment_id", commentID, "err", err)
		return
	}
	s.logger.Info("accepted pending comment and sent magic link", "site", siteCfg.ID, "post", payload.Post, "comment_id", commentID)
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	now := s.now().UTC()
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")

	ip := s.clientIP(r)
	if !s.verifyLimiter.Allow(ip, now) {
		w.Header().Set("Retry-After", "30")
		s.renderVerifyPage(w, http.StatusTooManyRequests, verifyPageData{
			Lang:    "en",
			Title:   "Too many requests",
			Status:  "ERR 429 // THROTTLED",
			Heading: "Please wait a moment",
			Message: "Too many verification attempts from your address. Please retry shortly.",
		})
		return
	}

	rawToken := strings.TrimSpace(r.URL.Query().Get("token"))
	claims, err := ccrypto.VerifyMagicToken(rawToken, &s.magicPriv.PublicKey, now)
	if err != nil {
		s.logger.Info("rejected verify link", "ip", ip, "reason", err.Error())
		msg := "This confirmation link is invalid or has expired (links are valid for 24 hours)."
		if errors.Is(err, ccrypto.ErrExpiredToken) {
			msg = "This confirmation link has expired. Verification links are valid for 24 hours; please submit your comment again."
		}
		s.renderVerifyPage(w, http.StatusBadRequest, verifyPageData{
			Lang:    "en",
			Title:   "Link invalid or expired",
			Status:  "ERR // INVALID TOKEN",
			Heading: "Verification link expired or invalid",
			Message: msg,
		})
		return
	}

	siteCfg, ok := s.cfg.Sites[claims.Site]
	if !ok {
		s.renderVerifyPage(w, http.StatusBadRequest, verifyPageData{
			Lang:    "en",
			Title:   "Unknown site",
			Status:  "ERR // UNKNOWN SITE",
			Heading: "Verification failed",
			Message: "This confirmation link does not match an active blog.",
		})
		return
	}

	published, err := s.store.PublishPending(r.Context(), claims.CommentID, claims.Site, now)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.renderVerifyPage(w, http.StatusGone, verifyPageData{
				Lang:     siteCfg.DefaultLang,
				Title:    "Already confirmed or expired",
				Status:   "INFO // ALREADY PROCESSED",
				Heading:  "This link has already been used or expired",
				Message:  "If you already clicked this link, your comment is live on the article.",
				ReturnTo: siteCfg.Origin,
				LinkText: siteCfg.Name,
			})
			return
		}
		s.logger.Error("publish comment failed", "site", claims.Site, "comment_id", claims.CommentID, "err", err)
		s.renderVerifyPage(w, http.StatusInternalServerError, verifyPageData{
			Lang:    siteCfg.DefaultLang,
			Title:   "Error",
			Status:  "ERR 500 // INTERNAL",
			Heading: "Could not publish comment",
			Message: "An internal error occurred while publishing your comment. Please try again later.",
		})
		return
	}

	s.logger.Info("published comment", "site", published.Site, "post", published.Post, "comment_id", published.ID)

	returnURL := resolvePostURL(siteCfg.Origin, published.Post, published.PostURL) + "#comments"
	if strings.HasPrefix(published.Lang, "cs") {
		s.renderVerifyPage(w, http.StatusOK, verifyPageData{
			Lang:     "cs",
			Title:    "Komentář zveřejněn",
			Status:   "OK // KOMENTÁŘ ZVEŘEJNĚN",
			Heading:  "Váš komentář je zveřejněn",
			Message:  "Děkujeme za potvrzení. Komentář je nyní viditelný pod článkem.",
			ReturnTo: returnURL,
			LinkText: "Zpět na článek",
		})
		return
	}

	s.renderVerifyPage(w, http.StatusOK, verifyPageData{
		Lang:     "en",
		Title:    "Comment published",
		Status:   "OK // COMMENT PUBLISHED",
		Heading:  "Your comment is now live",
		Message:  "Thanks for confirming your email address. Your comment is now visible under the article.",
		ReturnTo: returnURL,
		LinkText: "Return to article",
	})
}

func (s *Server) handleVerifyCSS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write([]byte(verifyCSS))
}

func (s *Server) verifySignedRequest(r *http.Request, method string, siteCfg config.SiteConfig, post string, body []byte, now time.Time) error {
	token := strings.TrimSpace(r.Header.Get(headerToken))
	tsStr := strings.TrimSpace(r.Header.Get(headerTimestamp))
	nonce := strings.TrimSpace(r.Header.Get(headerNonce))
	sig := strings.TrimSpace(r.Header.Get(headerSignature))

	if token == "" || tsStr == "" || nonce == "" || sig == "" {
		return ccrypto.ErrInvalidSignature
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return ccrypto.ErrTimestampSkew
	}
	if _, err := ccrypto.VerifyBuildToken(token, siteCfg.PubKey, siteCfg.ID, siteCfg.MaxTokenAgeDur, now); err != nil {
		return err
	}
	maxSkew := time.Duration(s.cfg.Server.MaxSkewSec) * time.Second
	if err := ccrypto.VerifyRequest(token, method, siteCfg.ID, post, ts, nonce, body, sig, now, maxSkew); err != nil {
		return err
	}
	// Check replay nonce only after cryptographic validity is proven.
	if !s.nonces.CheckAndMark(siteCfg.ID+":"+method+":"+nonce, now) {
		return errors.New("replayed nonce")
	}
	return nil
}

func (s *Server) writeCORSHeaders(w http.ResponseWriter, origin string) {
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, "+headerToken+", "+headerTimestamp+", "+headerNonce+", "+headerSignature)
	w.Header().Set("Access-Control-Max-Age", "86400")
	w.Header().Set("Vary", "Origin")
}

func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.Server.TrustProxy {
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if ip := net.ParseIP(xri); ip != nil {
				return ip.String()
			}
		}
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if ip := net.ParseIP(first); ip != nil {
				return ip.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// StartCleanup runs periodic deletion of expired unverified pending comments.
func (s *Server) StartCleanup(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Hour
	}
	ticker := time.NewTicker(interval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				cutoff := s.now().UTC().Add(-ccrypto.MagicLinkMaxAge - time.Hour)
				if n, err := s.store.PruneExpiredPending(ctx, cutoff); err != nil {
					s.logger.Error("prune expired pending comments failed", "err", err)
				} else if n > 0 {
					s.logger.Info("pruned expired pending comments", "count", n)
				}
			}
		}
	}()
}

func isValidPostPath(p string) bool {
	if len(p) == 0 || len(p) > maxPostPathLen || !strings.HasPrefix(p, "/") {
		return false
	}
	if strings.Contains(p, "..") || strings.ContainsAny(p, " \t\r\n?#") {
		return false
	}
	for _, r := range p {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func cleanAuthor(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" || !utf8.ValidString(s) {
		return "", false
	}
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) {
			return "", false
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	n := utf8.RuneCountInString(out)
	if n < 1 || n > maxAuthorRunes {
		return "", false
	}
	return out, true
}

func cleanEmail(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 5 || len(s) > 254 || strings.ContainsAny(s, "\r\n") {
		return "", false
	}
	addr, err := mail.ParseAddress(s)
	if err != nil || addr.Address == "" || addr.Address != s {
		return "", false
	}
	at := strings.LastIndexByte(addr.Address, '@')
	if at <= 0 || !strings.Contains(addr.Address[at+1:], ".") {
		return "", false
	}
	return addr.Address, true
}

func cleanBody(s string) (string, bool) {
	if !utf8.ValidString(s) {
		return "", false
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.TrimSpace(s)
	for _, r := range s {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return "", false
		}
	}
	n := utf8.RuneCountInString(s)
	if n < minBodyRunes || n > maxBodyRunes {
		return "", false
	}
	return s, true
}

func cleanLang(lang, fallback string) string {
	lang = strings.ToLower(strings.TrimSpace(lang))
	if lang == "cs" || lang == "en" {
		return lang
	}
	if strings.HasPrefix(lang, "cs-") {
		return "cs"
	}
	if strings.HasPrefix(lang, "en-") {
		return "en"
	}
	if fallback != "" {
		return fallback
	}
	return "en"
}

func resolvePostURL(siteOrigin, postPath, provided string) string {
	provided = strings.TrimSpace(provided)
	if provided != "" {
		if u, err := url.ParseRequestURI(provided); err == nil {
			base := u.Scheme + "://" + u.Host
			if base == siteOrigin && strings.HasPrefix(u.Path, "/") {
				return base + u.Path
			}
		}
	}
	return siteOrigin + postPath
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

type verifyPageData struct {
	Lang     string
	Title    string
	Status   string
	Heading  string
	Message  string
	ReturnTo string
	LinkText string
}

var verifyTmpl = template.Must(template.New("verify").Parse(`<!DOCTYPE html>
<html lang="{{ .Lang }}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="color-scheme" content="dark">
  <title>{{ .Title }}</title>
  <link rel="stylesheet" href="/v1/verify.css">
</head>
<body>
  <main class="card">
    <p class="status">{{ .Status }}</p>
    <h1>{{ .Heading }}</h1>
    <p class="msg">{{ .Message }}</p>
    {{- if .ReturnTo }}
    <p class="actions"><a class="btn" href="{{ .ReturnTo }}">{{ .LinkText }}</a></p>
    {{- end }}
  </main>
</body>
</html>
`))

const verifyCSS = `:root{color-scheme:dark}
body{margin:0;min-block-size:100dvb;display:grid;place-items:center;padding:1.5rem;background:#090b0f;color:#edf1f7;font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;line-height:1.6}
.card{inline-size:min(100%,32rem);padding:2rem;background:#10141c;border:1px solid #465368;border-radius:.75rem;display:grid;gap:1rem}
.status{margin:0;color:#5ce1e6;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.8rem;letter-spacing:.08em}
h1{margin:0;font-size:1.5rem;line-height:1.2}
.msg{margin:0;color:#adb8c8}
.actions{margin:.5rem 0 0}
.btn{display:inline-flex;align-items:center;min-block-size:2.75rem;padding:.55rem 1.1rem;background:#5ce1e6;color:#071619;border-radius:.375rem;text-decoration:none;font-weight:600}
.btn:focus-visible{outline:2px solid #5ce1e6;outline-offset:3px}
@media (forced-colors:active){.card,.btn{border:1px solid CanvasText}}
`

func (s *Server) renderVerifyPage(w http.ResponseWriter, status int, data verifyPageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = verifyTmpl.Execute(w, data)
}
