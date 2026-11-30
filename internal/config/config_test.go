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
