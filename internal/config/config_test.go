package config_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/ondrej-li/comments/internal/config"
)

// minimalConfig is the smallest configuration ApplyDefaultsAndValidate accepts,
// so a test can change one field and see only that field's effect.
func minimalConfig() *config.Config {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return &config.Config{
		Server: config.ServerConfig{
			PublicURL:    "https://comments.example",
			MagicKeyFile: "/nonexistent/magic.pem",
		},
		SMTP: config.SMTPConfig{From: "comments@ondralinek.cz"},
		Sites: map[string]config.SiteConfig{
			"ai": {Origin: "https://ai.example", PubKey: &key.PublicKey},
		},
	}
}

// The EHLO name cannot stay empty or become "localhost": Postfix with
// reject_non_fqdn_helo_hostname refuses that at RCPT TO, so a magic-link email
// would never be queued.
func TestHeloDefaultsToTheSenderDomain(t *testing.T) {
	cfg := minimalConfig()
	if err := cfg.ApplyDefaultsAndValidate(); err != nil {
		t.Fatal(err)
	}
	if cfg.SMTP.Helo != "ondralinek.cz" {
		t.Fatalf("helo = %q, want the domain of [smtp] from", cfg.SMTP.Helo)
	}
}

func TestHeloCanBeOverridden(t *testing.T) {
	cfg := minimalConfig()
	cfg.SMTP.Helo = "mail.ondralinek.cz"
	if err := cfg.ApplyDefaultsAndValidate(); err != nil {
		t.Fatal(err)
	}
	if cfg.SMTP.Helo != "mail.ondralinek.cz" {
		t.Fatalf("helo = %q", cfg.SMTP.Helo)
	}
}

func TestHeloRejectsNamesAReceiverRefuses(t *testing.T) {
	for _, helo := range []string{"localhost", "mail ondralinek.cz", ".ondralinek.cz", "ondralinek.cz."} {
		cfg := minimalConfig()
		cfg.SMTP.Helo = helo
		if err := cfg.ApplyDefaultsAndValidate(); err == nil {
			t.Errorf("helo %q was accepted", helo)
		}
	}
}

func TestHeloCannotBeDerivedFromAnAddressWithoutDomain(t *testing.T) {
	cfg := minimalConfig()
	cfg.SMTP.From = "comments"
	err := cfg.ApplyDefaultsAndValidate()
	if err == nil || !strings.Contains(err.Error(), "helo") {
		t.Fatalf("err = %v, want a helo complaint", err)
	}
}

func TestDefaultSenderEmailIsNoreply(t *testing.T) {
	cfg := minimalConfig()
	cfg.SMTP.From = ""
	if err := cfg.ApplyDefaultsAndValidate(); err != nil {
		t.Fatal(err)
	}
	if cfg.SMTP.From != "noreply@ondralinek.cz" {
		t.Fatalf("SMTP.From = %q, want noreply@ondralinek.cz", cfg.SMTP.From)
	}
	if cfg.SMTP.Helo != "ondralinek.cz" {
		t.Fatalf("SMTP.Helo = %q, want ondralinek.cz", cfg.SMTP.Helo)
	}
	if got := cfg.Sites["ai"].FromEmail; got != "noreply@ondralinek.cz" {
		t.Fatalf("Sites[ai].FromEmail = %q, want inherited noreply@ondralinek.cz", got)
	}
}

func TestSiteOverridesAndInheritance(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := minimalConfig()
	cfg.SMTP.From = "noreply@ondralinek.cz"
	cfg.Moderator.NotifyEmail = "me@ondralinek.cz"
	cfg.Sites["kcna"] = config.SiteConfig{
		Origin:         "https://kcna.example",
		PubKey:         &key.PublicKey,
		FromEmail:      "kcna-noreply@ondralinek.cz",
		NotifyEmail:    "kcna-mod@ondralinek.cz",
		EmailPrefix:    "KCNA",
		EmailTheme:     "juche",
		ModerationNote: "Satirical KCNA archive",
	}
	if err := cfg.ApplyDefaultsAndValidate(); err != nil {
		t.Fatal(err)
	}
	if got := cfg.Sites["ai"].FromEmail; got != "noreply@ondralinek.cz" {
		t.Fatalf("ai.FromEmail = %q, want noreply@ondralinek.cz", got)
	}
	if got := cfg.Sites["ai"].NotifyEmail; got != "me@ondralinek.cz" {
		t.Fatalf("ai.NotifyEmail = %q, want me@ondralinek.cz", got)
	}
	if got := cfg.Sites["kcna"].FromEmail; got != "kcna-noreply@ondralinek.cz" {
		t.Fatalf("kcna.FromEmail = %q", got)
	}
	if got := cfg.Sites["kcna"].NotifyEmail; got != "kcna-mod@ondralinek.cz" {
		t.Fatalf("kcna.NotifyEmail = %q", got)
	}
	if got := cfg.Sites["kcna"].EmailPrefix; got != "KCNA" {
		t.Fatalf("kcna.EmailPrefix = %q", got)
	}
	if got := cfg.Sites["kcna"].EmailTheme; got != "dprk" {
		t.Fatalf("kcna.EmailTheme = %q, want dprk", got)
	}
	if got := cfg.Sites["kcna"].ModerationNote; got != "Satirical KCNA archive" {
		t.Fatalf("kcna.ModerationNote = %q", got)
	}

	bad := minimalConfig()
	s := bad.Sites["ai"]
	s.EmailTheme = "neon-pink"
	bad.Sites["ai"] = s
	if err := bad.ApplyDefaultsAndValidate(); err == nil {
		t.Fatalf("expected error for unsupported email_theme")
	}
}

func TestInvalidEmailAddressesRejected(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*config.Config)
	}{
		{"bad smtp from", func(c *config.Config) { c.SMTP.From = "bad@localhost"; c.SMTP.Helo = "ondralinek.cz" }},
		{"bad moderator notify", func(c *config.Config) { c.Moderator.NotifyEmail = "not-an-email" }},
		{"bad site from", func(c *config.Config) {
			s := c.Sites["ai"]
			s.FromEmail = "bad"
			c.Sites["ai"] = s
		}},
		{"bad site notify", func(c *config.Config) {
			s := c.Sites["ai"]
			s.NotifyEmail = "bad@localhost"
			c.Sites["ai"] = s
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := minimalConfig()
			tc.mutate(cfg)
			if err := cfg.ApplyDefaultsAndValidate(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestPoWConfigDefaultsAndValidation(t *testing.T) {
	cfg := minimalConfig()
	s := cfg.Sites["ai"]
	s.PoWBits = 17
	cfg.Sites["ai"] = s
	if err := cfg.ApplyDefaultsAndValidate(); err != nil {
		t.Fatalf("valid pow_bits rejected: %v", err)
	}
	if got := cfg.Sites["ai"].PoWRounds; got != 4 {
		t.Fatalf("default PoWRounds = %d, want 4", got)
	}

	for _, tc := range []struct {
		name   string
		bits   int
		rounds int
	}{
		{"negative bits", -1, 0},
		{"too many bits", 33, 4},
		{"negative rounds", 17, -1},
		{"too many rounds", 17, 17},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := minimalConfig()
			st := c.Sites["ai"]
			st.PoWBits = tc.bits
			st.PoWRounds = tc.rounds
			c.Sites["ai"] = st
			if err := c.ApplyDefaultsAndValidate(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}
