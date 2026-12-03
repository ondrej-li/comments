package config

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	ccrypto "github.com/ondrej-li/comments/internal/crypto"
	"github.com/ondrej-li/comments/internal/pow"
)

// Config holds the full runtime configuration for comments-server and comments-moderate.
type Config struct {
	Server    ServerConfig          `toml:"server"`
	SMTP      SMTPConfig            `toml:"smtp"`
	RateLimit RateLimitConfig       `toml:"ratelimit"`
	Moderator ModeratorConfig       `toml:"moderator"`
	Sites     map[string]SiteConfig `toml:"site"`
}

type ModeratorConfig struct {
	APIURL          string  `toml:"api_url"`
	APIKeyEnv       string  `toml:"api_key_env"`
	Model           string  `toml:"model"`
	MinConfidence   float64 `toml:"min_confidence"`
	MaxURLs         int     `toml:"max_urls"`
	NotifyEmail     string  `toml:"notify_email"`
	NotifyOnApprove bool    `toml:"notify_on_approve"`
}

type ServerConfig struct {
	Listen       string `toml:"listen"`
	PublicURL    string `toml:"public_url"`
	DBPath       string `toml:"db_path"`
	MagicKeyFile string `toml:"magic_key_file"`
	TrustProxy   bool   `toml:"trust_proxy"`
	MaxSkewSec   int    `toml:"max_skew_seconds"`
}

type SMTPConfig struct {
	Addr     string `toml:"addr"`
	From     string `toml:"from"`
	Username string `toml:"username"`
	Password string `toml:"password"`
	StartTLS bool   `toml:"starttls"`
	// Helo is the name sent in EHLO; empty derives it from the From domain. It
	// must be a fully-qualified domain name: Postfix with
	// reject_non_fqdn_helo_hostname rejects anything else at RCPT TO.
	Helo string `toml:"helo"`
}

type RateLimitConfig struct {
	GetPerMinute        float64 `toml:"get_per_minute"`
	GetBurst            int     `toml:"get_burst"`
	PostPer10Min        float64 `toml:"post_per_10min"`
	PostBurst           int     `toml:"post_burst"`
	VerifyPerMinute     float64 `toml:"verify_per_minute"`
	VerifyBurst         int     `toml:"verify_burst"`
	EmailCooldownPerHr  float64 `toml:"email_per_hour"`
	EmailCooldownBurst  int     `toml:"email_burst"`
}

type SiteConfig struct {
	Name           string `toml:"name"`
	Origin         string `toml:"origin"`
	PublicKey      string `toml:"public_key"`
	PublicKeyFile  string `toml:"public_key_file"`
	MaxTokenAge    string `toml:"max_token_age"`
	DefaultLang    string `toml:"default_lang"`
	FromEmail      string `toml:"from_email"`
	NotifyEmail    string `toml:"notify_email"`
	EmailPrefix    string `toml:"email_prefix"`
	EmailTheme     string `toml:"email_theme"`
	ModerationNote string `toml:"moderation_note"`
	PoWBits        int    `toml:"pow_bits"`
	PoWRounds      int    `toml:"pow_rounds"`

	// Populated during Load/Compile.
	ID              string           `toml:"-"`
	PubKey          *ecdsa.PublicKey `toml:"-"`
	MaxTokenAgeDur  time.Duration    `toml:"-"`
}

// Load parses a TOML configuration file and resolves all per-site EC public keys.
func Load(path string) (*Config, error) {
	var cfg Config
	if _, err := toml.DecodeFile(path, &cfg); err != nil {
		return nil, fmt.Errorf("decode config %s: %w", path, err)
	}
	if err := cfg.ApplyDefaultsAndValidate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// ApplyDefaultsAndValidate normalizes defaults and checks required fields.
func (c *Config) ApplyDefaultsAndValidate() error {
	if c.Server.Listen == "" {
		c.Server.Listen = "127.0.0.1:8091"
	}
	if c.Server.PublicURL == "" {
		return errors.New("server.public_url is required")
	}
	c.Server.PublicURL = strings.TrimRight(c.Server.PublicURL, "/")
	if _, err := url.ParseRequestURI(c.Server.PublicURL); err != nil {
		return fmt.Errorf("invalid server.public_url: %w", err)
	}
	if c.Server.DBPath == "" {
		c.Server.DBPath = "/var/lib/comments/comments.db"
	}
	if c.Server.MagicKeyFile == "" {
		return errors.New("server.magic_key_file is required")
	}
	if c.Server.MaxSkewSec <= 0 {
		c.Server.MaxSkewSec = 120
	}

	if c.SMTP.Addr == "" {
		c.SMTP.Addr = "127.0.0.1:25"
	}
	if c.SMTP.From == "" {
		c.SMTP.From = "noreply@ondralinek.cz"
	}
	if c.SMTP.Helo == "" {
		c.SMTP.Helo = heloFromAddress(c.SMTP.From)
	}
	if err := validateHeloName(c.SMTP.Helo); err != nil {
		return fmt.Errorf("[smtp] helo: %w", err)
	}
	if err := validateEmailAddress(c.SMTP.From); err != nil {
		return fmt.Errorf("[smtp] from: %w", err)
	}

	if c.RateLimit.GetPerMinute <= 0 {
		c.RateLimit.GetPerMinute = 60
	}
	if c.RateLimit.GetBurst <= 0 {
		c.RateLimit.GetBurst = 20
	}
	if c.RateLimit.PostPer10Min <= 0 {
		c.RateLimit.PostPer10Min = 5
	}
	if c.RateLimit.PostBurst <= 0 {
		c.RateLimit.PostBurst = 3
	}
	if c.RateLimit.VerifyPerMinute <= 0 {
		c.RateLimit.VerifyPerMinute = 30
	}
	if c.RateLimit.VerifyBurst <= 0 {
		c.RateLimit.VerifyBurst = 10
	}
	if c.RateLimit.EmailCooldownPerHr <= 0 {
		c.RateLimit.EmailCooldownPerHr = 3
	}
	if c.RateLimit.EmailCooldownBurst <= 0 {
		c.RateLimit.EmailCooldownBurst = 2
	}

	if c.Moderator.APIURL == "" {
		c.Moderator.APIURL = "https://api.deepseek.com/chat/completions"
	}
	if c.Moderator.APIKeyEnv == "" {
		c.Moderator.APIKeyEnv = "DEEPSEEK_API_KEY"
	}
	if c.Moderator.Model == "" {
		c.Moderator.Model = "deepseek-chat"
	}
	if c.Moderator.MinConfidence <= 0 || c.Moderator.MinConfidence > 1 {
		c.Moderator.MinConfidence = 0.85
	}
	if c.Moderator.MaxURLs <= 0 {
		c.Moderator.MaxURLs = 2
	}
	if c.Moderator.NotifyEmail != "" {
		if err := validateEmailAddress(c.Moderator.NotifyEmail); err != nil {
			return fmt.Errorf("[moderator] notify_email: %w", err)
		}
	}

	if len(c.Sites) == 0 {
		return errors.New("at least one [site.<id>] must be configured")
	}

	for id, site := range c.Sites {
		site.ID = id
		if site.Name == "" {
			site.Name = id
		}
		if site.Origin == "" {
			return fmt.Errorf("site %q: origin is required", id)
		}
		site.Origin = strings.TrimRight(site.Origin, "/")
		u, err := url.ParseRequestURI(site.Origin)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("site %q: invalid origin %q", id, site.Origin)
		}
		if site.DefaultLang == "" {
			site.DefaultLang = "en"
		}
		if site.FromEmail == "" {
			site.FromEmail = c.SMTP.From
		} else if err := validateEmailAddress(site.FromEmail); err != nil {
			return fmt.Errorf("site %q: from_email: %w", id, err)
		}
		if site.NotifyEmail == "" {
			site.NotifyEmail = c.Moderator.NotifyEmail
		} else if err := validateEmailAddress(site.NotifyEmail); err != nil {
			return fmt.Errorf("site %q: notify_email: %w", id, err)
		}
		if site.MaxTokenAge != "" {
			dur, err := time.ParseDuration(site.MaxTokenAge)
			if err != nil {
				return fmt.Errorf("site %q: invalid max_token_age %q: %w", id, site.MaxTokenAge, err)
			}
			site.MaxTokenAgeDur = dur
		}
		switch strings.ToLower(strings.TrimSpace(site.EmailTheme)) {
		case "", "default":
			site.EmailTheme = ""
		case "dprk", "juche":
			site.EmailTheme = "dprk"
		default:
			return fmt.Errorf("site %q: unsupported email_theme %q (expected default or dprk)", id, site.EmailTheme)
		}
		site.ModerationNote = strings.TrimSpace(site.ModerationNote)
		if site.PoWBits < 0 || site.PoWBits > pow.MaxBits {
			return fmt.Errorf("site %q: pow_bits must be between 0 and %d", id, pow.MaxBits)
		}
		if site.PoWRounds < 0 || site.PoWRounds > pow.MaxRounds {
			return fmt.Errorf("site %q: pow_rounds must be between 0 and %d", id, pow.MaxRounds)
		}
		if site.PoWBits > 0 && site.PoWRounds == 0 {
			site.PoWRounds = pow.DefaultRounds
		}
		switch {
		case site.PubKey != nil:
			// Already populated (e.g. tests).
		case site.PublicKeyFile != "":
			pub, err := ccrypto.LoadPublicKey(site.PublicKeyFile)
			if err != nil {
				return fmt.Errorf("site %q: load public_key_file: %w", id, err)
			}
			site.PubKey = pub
		case site.PublicKey != "":
			pub, err := ccrypto.ParsePublicKeyPEM([]byte(site.PublicKey))
			if err != nil {
				return fmt.Errorf("site %q: parse public_key: %w", id, err)
			}
			site.PubKey = pub
		default:
			return fmt.Errorf("site %q: public_key or public_key_file is required", id)
		}
		c.Sites[id] = site
	}
	return nil
}

// FindOrigin returns true if origin matches any registered site.
func (c *Config) FindOrigin(origin string) bool {
	origin = strings.TrimRight(origin, "/")
	for _, s := range c.Sites {
		if s.Origin == origin {
			return true
		}
	}
	return false
}

// heloFromAddress is the domain of a sender address, used as the EHLO name when
// [smtp] helo is not set.
func heloFromAddress(addr string) string {
	if parsed, err := mail.ParseAddress(addr); err == nil && parsed.Address != "" {
		addr = parsed.Address
	}
	at := strings.LastIndex(addr, "@")
	if at < 0 {
		return ""
	}
	return strings.Trim(strings.TrimSpace(addr[at+1:]), "[]>")
}

func validateEmailAddress(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, "\r\n") {
		return errors.New("invalid email address")
	}
	parsed, err := mail.ParseAddress(raw)
	if err != nil || parsed.Address == "" {
		return fmt.Errorf("invalid email address %q", raw)
	}
	at := strings.LastIndexByte(parsed.Address, '@')
	if at <= 0 || !strings.Contains(parsed.Address[at+1:], ".") {
		return fmt.Errorf("email address %q must include a fully-qualified domain", raw)
	}
	return nil
}

// validateHeloName refuses what a strict receiving MTA refuses: net/smtp's
// default "localhost" and any other name without a dot.
func validateHeloName(name string) error {
	if name == "" {
		return errors.New("cannot be derived from [smtp] from; set it explicitly")
	}
	if strings.ContainsAny(name, " \t\r\n") {
		return fmt.Errorf("%q must not contain whitespace", name)
	}
	if !strings.Contains(name, ".") || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") {
		return fmt.Errorf("%q must be a fully-qualified domain name, e.g. mail.example.com", name)
	}
	if len(name) > 253 {
		return fmt.Errorf("%q is longer than 253 bytes", name)
	}
	return nil
}
