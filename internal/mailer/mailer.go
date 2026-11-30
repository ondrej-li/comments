package mailer

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/smtp"
	"strings"
	"time"
)

// MagicLinkEmail contains the fields needed to deliver a verification magic link.
type MagicLinkEmail struct {
	From      string
	To        string
	SiteName  string
	PostURL   string
	Author    string
	Preview   string
	MagicLink string
	Lang      string
}

// Sender abstracts email delivery for production SMTP and tests.
type Sender interface {
	SendMagicLink(ctx context.Context, msg MagicLinkEmail) error
}

// SMTPSender delivers plain-text UTF-8 verification emails through local Postfix or an SMTP relay.
type SMTPSender struct {
	Addr     string
	Username string
	Password string
	StartTLS bool
	Timeout  time.Duration
	// Helo is the name announced in EHLO. Empty derives it from the From domain.
	// It cannot be left to net/smtp, which says "EHLO localhost": Postfix with
	// reject_non_fqdn_helo_hostname refuses that at RCPT TO with 504 5.5.2, so
	// every verification email would be rejected before it was queued.
	Helo string
}

func (s *SMTPSender) SendMagicLink(ctx context.Context, msg MagicLinkEmail) error {
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(dialCtx, "tcp", s.Addr)
	if err != nil {
		return fmt.Errorf("dial smtp %s: %w", s.Addr, err)
	}
	if deadline, ok := dialCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	host, _, err := net.SplitHostPort(s.Addr)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("parse smtp addr %s: %w", s.Addr, err)
	}

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("smtp client: %w", err)
	}
	defer func() { _ = client.Close() }()

	helo := s.Helo
	if helo == "" {
		helo = HeloName(msg.From)
	}
	if err := client.Hello(helo); err != nil {
		return fmt.Errorf("smtp EHLO %s: %w", helo, err)
	}

	if s.StartTLS {
		if err := client.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
			return fmt.Errorf("smtp starttls: %w", err)
		}
	}
	if s.Username != "" {
		auth := smtp.PlainAuth("", s.Username, s.Password, host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}

	from := sanitizeHeader(msg.From)
	to := sanitizeHeader(msg.To)
	if err := client.Mail(from); err != nil {
		return fmt.Errorf("smtp MAIL FROM: %w", err)
	}
	if err := client.Rcpt(to); err != nil {
		return fmt.Errorf("smtp RCPT TO: %w", err)
	}
	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp DATA: %w", err)
	}

	raw := BuildMessage(msg)
	if _, err := w.Write([]byte(raw)); err != nil {
		return fmt.Errorf("smtp write body: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("smtp close data: %w", err)
	}
	return client.Quit()
}

// BuildMessage formats a clean RFC 5322 UTF-8 plain-text verification email in EN or CS.
func BuildMessage(msg MagicLinkEmail) string {
	from := sanitizeHeader(msg.From)
	to := sanitizeHeader(msg.To)
	site := sanitizeHeader(msg.SiteName)
	preview := truncateRunes(strings.TrimSpace(msg.Preview), 240)

	var subject, body string
	if strings.HasPrefix(strings.ToLower(msg.Lang), "cs") {
		subject = fmt.Sprintf("Potvrďte svůj komentář na %s", site)
		body = fmt.Sprintf(
			"Dobrý den (%s),\n\n"+
				"pro zveřejnění vašeho komentáře pod článkem %s klikněte prosím na následující odkaz (platnost 24 hodin):\n\n"+
				"%s\n\n"+
				"Náhled komentáře:\n> %s\n\n"+
				"Pokud jste tento komentář neposílali, tento e-mail jednoduše ignorujte — nic se nezveřejní.\n",
			sanitizeHeader(msg.Author),
			sanitizeHeader(msg.PostURL),
			sanitizeHeader(msg.MagicLink),
			strings.ReplaceAll(preview, "\n", "\n> "),
		)
	} else {
		subject = fmt.Sprintf("Confirm your comment on %s", site)
		body = fmt.Sprintf(
			"Hello %s,\n\n"+
				"To publish your comment on %s, click the verification link below (valid for 24 hours):\n\n"+
				"%s\n\n"+
				"Comment preview:\n> %s\n\n"+
				"If you did not submit this comment, simply ignore this email — nothing will be published.\n",
			sanitizeHeader(msg.Author),
			sanitizeHeader(msg.PostURL),
			sanitizeHeader(msg.MagicLink),
			strings.ReplaceAll(preview, "\n", "\n> "),
		)
	}

	headers := []string{
		"From: " + from,
		"To: " + to,
		"Subject: " + encodeHeaderUTF8(subject),
		"Date: " + time.Now().UTC().Format(time.RFC1123Z),
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=UTF-8",
		"Auto-Submitted: auto-generated",
	}
	return strings.Join(headers, "\r\n") + "\r\n\r\n" + body
}

// HeloName is the EHLO name for a sender address: the domain of the From header,
// which is the one name that is certain to be a fully-qualified domain the
// receiving MTA is willing to accept.
func HeloName(from string) string {
	at := strings.LastIndex(from, "@")
	if at < 0 {
		return "localhost"
	}
	name := strings.Trim(strings.TrimSpace(from[at+1:]), "[]>")
	if name == "" {
		return "localhost"
	}
	return name
}

func sanitizeHeader(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	return strings.TrimSpace(s)
}

func encodeHeaderUTF8(s string) string {
	for _, r := range s {
		if r > 127 {
			// RFC 2047 UTF-8 Base64 encoding for Czech diacritics in Subject.
			return "=?UTF-8?B?" + encodeBase64(s) + "?="
		}
	}
	return s
}

func encodeBase64(s string) string {
	const table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	b := []byte(s)
	var out strings.Builder
	out.Grow(((len(b) + 2) / 3) * 4)
	for i := 0; i < len(b); i += 3 {
		var n uint32
		rem := len(b) - i
		n |= uint32(b[i]) << 16
		if rem > 1 {
			n |= uint32(b[i+1]) << 8
		}
		if rem > 2 {
			n |= uint32(b[i+2])
		}
		out.WriteByte(table[(n>>18)&63])
		out.WriteByte(table[(n>>12)&63])
		if rem > 1 {
			out.WriteByte(table[(n>>6)&63])
		} else {
			out.WriteByte('=')
		}
		if rem > 2 {
			out.WriteByte(table[n&63])
		} else {
			out.WriteByte('=')
		}
	}
	return out.String()
}

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}
