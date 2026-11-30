package mailer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	htmltmpl "html/template"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"
)

// MagicLinkEmail contains the fields needed to deliver a commenter verification magic link.
type MagicLinkEmail struct {
	From         string
	To           string
	SiteName     string
	KickerPrefix string
	Theme        string
	PostURL      string
	Author       string
	Preview      string
	MagicLink    string
	Lang         string
}

// EscalationEmail is sent to the blog owner when automated moderation escalates a comment.
type EscalationEmail struct {
	From        string
	To          string
	SiteName    string
	PostURL     string
	Author      string
	Body        string
	Reason      string
	ApproveLink string
	RejectLink  string
}

// PublishedNoticeEmail notifies the blog owner of an auto-approved comment with a one-click hide link.
type PublishedNoticeEmail struct {
	From     string
	To       string
	SiteName string
	PostURL  string
	Author   string
	Body     string
	Reason   string
	HideLink string
}

// Sender abstracts email delivery for production SMTP and tests.
type Sender interface {
	SendMagicLink(ctx context.Context, msg MagicLinkEmail) error
	SendEscalation(ctx context.Context, msg EscalationEmail) error
	SendPublishedNotice(ctx context.Context, msg PublishedNoticeEmail) error
}

// SMTPSender delivers multipart/alternative (plain text + light/dark themed HTML) emails via SMTP.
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
	raw, err := BuildMagicLinkMessage(msg)
	if err != nil {
		return err
	}
	return s.sendRaw(ctx, msg.From, msg.To, raw)
}

func (s *SMTPSender) SendEscalation(ctx context.Context, msg EscalationEmail) error {
	raw, err := BuildEscalationMessage(msg)
	if err != nil {
		return err
	}
	return s.sendRaw(ctx, msg.From, msg.To, raw)
}

func (s *SMTPSender) SendPublishedNotice(ctx context.Context, msg PublishedNoticeEmail) error {
	raw, err := BuildPublishedNoticeMessage(msg)
	if err != nil {
		return err
	}
	return s.sendRaw(ctx, msg.From, msg.To, raw)
}

func (s *SMTPSender) sendRaw(ctx context.Context, from, to, raw string) error {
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
		helo = HeloName(from)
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

	cleanFrom := envelopeAddr(from)
	cleanTo := envelopeAddr(to)
	if err := client.Mail(cleanFrom); err != nil {
		return fmt.Errorf("smtp MAIL FROM: %w", err)
	}
	if err := client.Rcpt(cleanTo); err != nil {
		return fmt.Errorf("smtp RCPT TO: %w", err)
	}
	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp DATA: %w", err)
	}
	if _, err := w.Write([]byte(raw)); err != nil {
		return fmt.Errorf("smtp write body: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("smtp close data: %w", err)
	}
	return client.Quit()
}

// HeloName is the EHLO name for a sender address: the domain of the From header,
// which is the one name that is certain to be a fully-qualified domain the
// receiving MTA is willing to accept.
func HeloName(from string) string {
	addr := envelopeAddr(from)
	at := strings.LastIndex(addr, "@")
	if at < 0 {
		return "localhost"
	}
	name := strings.Trim(strings.TrimSpace(addr[at+1:]), "[]>")
	if name == "" {
		return "localhost"
	}
	return name
}

func envelopeAddr(raw string) string {
	clean := sanitizeHeader(raw)
	if parsed, err := mail.ParseAddress(clean); err == nil && parsed.Address != "" {
		return parsed.Address
	}
	return clean
}

type emailView struct {
	Theme          string
	Lang           string
	SiteName       string
	Kicker         string
	Preheader      string
	Heading        string
	Intro          string
	MetaLabel      string
	MetaValue      string
	QuoteLabel     string
	QuoteText      string
	PrimaryLabel   string
	PrimaryURL     string
	SecondaryLabel string
	SecondaryURL   string
	FallbackLabel  string
	FooterNote     string
}

// BuildMagicLinkMessage formats a multipart/alternative (plain text + themed HTML) verification email.
func BuildMagicLinkMessage(msg MagicLinkEmail) (string, error) {
	site := sanitizeHeader(msg.SiteName)
	author := sanitizeHeader(msg.Author)
	postURL := sanitizeHeader(msg.PostURL)
	magicLink := sanitizeHeader(msg.MagicLink)
	preview := truncateRunes(strings.TrimSpace(msg.Preview), 320)
	theme := strings.ToLower(strings.TrimSpace(msg.Theme))
	if theme == "juche" {
		theme = "dprk"
	}

	var subject, plainText string
	var view emailView

	kickerPrefix := sanitizeHeader(msg.KickerPrefix)
	formatKicker := func(label string) string {
		if kickerPrefix != "" {
			return kickerPrefix + " // " + label
		}
		return label
	}

	if theme == "dprk" {
		kicker := "★ ÚSTŘEDNÍ TISKOVÁ KANCELÁŘ // PROVĚŘENÍ PŘÍSPĚVKU"
		if kickerPrefix != "" {
			kicker = "★ " + kickerPrefix + " // PROVĚŘENÍ PŘÍSPĚVKU"
		}
		subject = fmt.Sprintf("★ Potvrďte svůj soudružský příspěvek — %s", site)
		plainText = fmt.Sprintf(
			"Čest práci, soudruhu (%s)!\n\n"+
				"Ústřední redakce archivu %s přijala váš soudružský příspěvek do lidové diskuze pod zprávou:\n%s\n\n"+
				"Pro ověření spojení a potvrzení vašeho příspěvku klikněte prosím do 24 hodin na následující odkaz:\n\n"+
				"%s\n\n"+
				"Po ověření a rychlé ideově-bezpečnostní prověrce bude příspěvek během několika minut zveřejněn pod zprávou.\n\n"+
				"Znění vašeho soudružského příspěvku:\n> %s\n\n"+
				"Pokud jste tento příspěvek neodeslali, tuto depeši ignorujte — nic nebude zveřejněno.\n\n"+
				"Čest práci! Džuče je věčné!\n",
			author, site, postURL, magicLink, strings.ReplaceAll(preview, "\n", "\n> "),
		)
		view = emailView{
			Theme:         "dprk",
			Lang:          "cs",
			SiteName:      site,
			Kicker:        kicker,
			Preheader:     "Čest práci, soudruhu! Klikněte do 24 hodin pro potvrzení vašeho příspěvku.",
			Heading:       "Čest práci, soudruhu!",
			Intro:         fmt.Sprintf("Vážený soudruhu / vážená soudružko (%s), ústřední redakce archivu %s přijala váš příspěvek do lidové diskuze. Kliknutím na tlačítko níže do 24 hodin potvrdíte spojení — po rychlé ideově-bezpečnostní prověrce se příspěvek během několika minut objeví pod zprávou.", author, site),
			MetaLabel:     "Zpráva agentury KCNA",
			MetaValue:     postURL,
			QuoteLabel:    "Znění vašeho soudružského příspěvku",
			QuoteText:     preview,
			PrimaryLabel:  "★ Potvrdit soudružský příspěvek",
			PrimaryURL:    magicLink,
			FallbackLabel: "Pokud tlačítko nefunguje, vložte tento ověřovací odkaz přímo do prohlížeče:",
			FooterNote:    "Pokud jste tento příspěvek neodeslali, tuto depeši ignorujte — nic nebude zveřejněno. Čest práci!",
		}
	} else if strings.HasPrefix(strings.ToLower(msg.Lang), "cs") {
		subject = fmt.Sprintf("Potvrďte svůj komentář na %s", site)
		plainText = fmt.Sprintf(
			"Dobrý den (%s),\n\n"+
				"pro potvrzení vašeho komentáře pod článkem %s klikněte prosím na následující odkaz (platnost 24 hodin):\n\n"+
				"%s\n\n"+
				"Po ověření a rychlé automatické kontrole se komentář během několika minut objeví pod článkem.\n\n"+
				"Náhled komentáře:\n> %s\n\n"+
				"Pokud jste tento komentář neposílali, tento e-mail jednoduše ignorujte — nic se nezveřejní.\n",
			author, postURL, magicLink, strings.ReplaceAll(preview, "\n", "\n> "),
		)
		view = emailView{
			Lang:          "cs",
			SiteName:      site,
			Kicker:        formatKicker("OVĚŘENÍ KOMENTÁŘE"),
			Preheader:     "Klikněte na odkaz do 24 hodin pro ověření vašeho komentáře.",
			Heading:       "Potvrďte svůj komentář",
			Intro:         fmt.Sprintf("Dobrý den (%s), pro potvrzení e-mailu u vašeho komentáře klikněte na tlačítko níže. Odkaz platí 24 hodin; po ověření a krátké automatické kontrole se komentář během několika minut objeví na stránce.", author),
			MetaLabel:     "Článek",
			MetaValue:     postURL,
			QuoteLabel:    "Náhled komentáře",
			QuoteText:     preview,
			PrimaryLabel:  "Potvrdit komentář",
			PrimaryURL:    magicLink,
			FallbackLabel: "Pokud tlačítko nefunguje, vložte tento odkaz do prohlížeče:",
			FooterNote:    "Pokud jste tento komentář neposílali, tento e-mail ignorujte — nic se nezveřejní.",
		}
	} else {
		subject = fmt.Sprintf("Confirm your comment on %s", site)
		plainText = fmt.Sprintf(
			"Hello %s,\n\n"+
				"To verify your comment on %s, click the link below (valid for 24 hours):\n\n"+
				"%s\n\n"+
				"Once verified, your comment will appear on the article within a few minutes after a quick automated check.\n\n"+
				"Comment preview:\n> %s\n\n"+
				"If you did not submit this comment, simply ignore this email — nothing will be published.\n",
			author, postURL, magicLink, strings.ReplaceAll(preview, "\n", "\n> "),
		)
		view = emailView{
			Lang:          "en",
			SiteName:      site,
			Kicker:        formatKicker("COMMENT VERIFICATION"),
			Preheader:     "Click within 24 hours to verify your comment.",
			Heading:       "Confirm your comment",
			Intro:         fmt.Sprintf("Hello %s — click below to confirm your email address. This link is valid for 24 hours; once verified, your comment will appear on the article within a few minutes after a quick automated check.", author),
			MetaLabel:     "Article",
			MetaValue:     postURL,
			QuoteLabel:    "Comment preview",
			QuoteText:     preview,
			PrimaryLabel:  "Verify comment",
			PrimaryURL:    magicLink,
			FallbackLabel: "If the button does not work, copy and paste this link into your browser:",
			FooterNote:    "If you did not submit this comment, simply ignore this email — nothing will be published.",
		}
	}

	return buildMultipart(msg.From, msg.To, subject, plainText, view)
}

// BuildEscalationMessage formats an owner review email with one-click Approve and Reject links.
func BuildEscalationMessage(msg EscalationEmail) (string, error) {
	site := sanitizeHeader(msg.SiteName)
	author := sanitizeHeader(msg.Author)
	postURL := sanitizeHeader(msg.PostURL)
	body := truncateRunes(strings.TrimSpace(msg.Body), 1200)
	reason := sanitizeHeader(msg.Reason)

	subject := fmt.Sprintf("[Moderation needed] Comment on %s", site)
	plainText := fmt.Sprintf(
		"A verified comment on %s requires your review.\n\n"+
			"Article: %s\n"+
			"Author:  %s\n"+
			"Reason:  %s\n\n"+
			"Comment:\n> %s\n\n"+
			"Approve & publish (valid 7 days):\n%s\n\n"+
			"Reject:\n%s\n",
		site, postURL, author, reason,
		strings.ReplaceAll(body, "\n", "\n> "),
		sanitizeHeader(msg.ApproveLink),
		sanitizeHeader(msg.RejectLink),
	)
	view := emailView{
		Lang:           "en",
		SiteName:       site,
		Kicker:         "MODERATION // ESCALATED FOR REVIEW",
		Preheader:      fmt.Sprintf("Comment by %s on %s needs review.", author, site),
		Heading:        "Comment waiting for review",
		Intro:          fmt.Sprintf("Author: %s. Automated check escalated this comment (%s).", author, reason),
		MetaLabel:      "Article",
		MetaValue:      postURL,
		QuoteLabel:     "Submitted comment",
		QuoteText:      body,
		PrimaryLabel:   "Approve & publish",
		PrimaryURL:     sanitizeHeader(msg.ApproveLink),
		SecondaryLabel: "Reject comment",
		SecondaryURL:   sanitizeHeader(msg.RejectLink),
		FallbackLabel:  "Approve link:",
		FooterNote:     "Action links are cryptographically signed and valid for 7 days.",
	}
	return buildMultipart(msg.From, msg.To, subject, plainText, view)
}

// BuildPublishedNoticeMessage formats a quiet owner notice for an auto-approved comment with a Hide link.
func BuildPublishedNoticeMessage(msg PublishedNoticeEmail) (string, error) {
	site := sanitizeHeader(msg.SiteName)
	author := sanitizeHeader(msg.Author)
	postURL := sanitizeHeader(msg.PostURL)
	body := truncateRunes(strings.TrimSpace(msg.Body), 1200)
	reason := sanitizeHeader(msg.Reason)

	subject := fmt.Sprintf("[Comment published] %s on %s", author, site)
	plainText := fmt.Sprintf(
		"A verified comment was approved by automated moderation and queued for static publish.\n\n"+
			"Article: %s\n"+
			"Author:  %s\n"+
			"Check:   %s\n\n"+
			"Comment:\n> %s\n\n"+
			"Hide / remove comment (valid 7 days):\n%s\n",
		postURL, author, reason,
		strings.ReplaceAll(body, "\n", "\n> "),
		sanitizeHeader(msg.HideLink),
	)
	view := emailView{
		Lang:          "en",
		SiteName:      site,
		Kicker:        "MODERATION // AUTO-APPROVED",
		Preheader:     fmt.Sprintf("New published comment by %s on %s.", author, site),
		Heading:       "New comment approved",
		Intro:         fmt.Sprintf("Author: %s. Automated check: %s. It will appear on the static page on the next rebuild.", author, reason),
		MetaLabel:     "Article",
		MetaValue:     postURL,
		QuoteLabel:    "Published comment",
		QuoteText:     body,
		PrimaryLabel:  "Hide / remove comment",
		PrimaryURL:    sanitizeHeader(msg.HideLink),
		FallbackLabel: "Direct hide link (valid 7 days):",
		FooterNote:    "No action is needed if the comment looks fine.",
	}
	return buildMultipart(msg.From, msg.To, subject, plainText, view)
}

func buildMultipart(from, to, subject, plainText string, view emailView) (string, error) {
	var htmlBuf bytes.Buffer
	tmpl := emailHTMLTmpl
	if view.Theme == "dprk" {
		tmpl = dprkEmailHTMLTmpl
	}
	if err := tmpl.Execute(&htmlBuf, view); err != nil {
		return "", fmt.Errorf("render email html: %w", err)
	}

	bBytes := make([]byte, 12)
	_, _ = rand.Read(bBytes)
	boundary := "alt-" + hex.EncodeToString(bBytes)

	plainQP := encodeQP(plainText)
	htmlQP := encodeQP(htmlBuf.String())

	headers := []string{
		"From: " + sanitizeHeader(from),
		"To: " + sanitizeHeader(to),
		"Subject: " + encodeHeaderUTF8(sanitizeHeader(subject)),
		"Date: " + time.Now().UTC().Format(time.RFC1123Z),
		"MIME-Version: 1.0",
		"Auto-Submitted: auto-generated",
		`Content-Type: multipart/alternative; boundary="` + boundary + `"`,
	}

	var out strings.Builder
	out.WriteString(strings.Join(headers, "\r\n"))
	out.WriteString("\r\n\r\n")

	out.WriteString("--" + boundary + "\r\n")
	out.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	out.WriteString("Content-Transfer-Encoding: quoted-printable\r\n\r\n")
	out.WriteString(plainQP)
	out.WriteString("\r\n--" + boundary + "\r\n")
	out.WriteString("Content-Type: text/html; charset=UTF-8\r\n")
	out.WriteString("Content-Transfer-Encoding: quoted-printable\r\n\r\n")
	out.WriteString(htmlQP)
	out.WriteString("\r\n--" + boundary + "--\r\n")

	return out.String(), nil
}

func encodeQP(s string) string {
	var buf bytes.Buffer
	w := quotedprintable.NewWriter(&buf)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return buf.String()
}

// Gmail-safe, light/dark-adaptive HTML email template:
// - Uses table layout + inline light-mode hex fallbacks (works even where <style> is stripped).
// - Declares color-scheme & supported-color-schemes meta + CSS for Apple Mail, iOS Mail, Outlook, Fastmail, Gmail.
// - Uses clean class selectors with !important inside @media (prefers-color-scheme: dark) with zero CSS vars.
var emailHTMLTmpl = htmltmpl.Must(htmltmpl.New("email").Parse(`<!DOCTYPE html>
<html lang="{{ .Lang }}" xmlns="http://www.w3.org/1999/xhtml">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="color-scheme" content="light dark">
  <meta name="supported-color-schemes" content="light dark">
  <title>{{ .Heading }}</title>
  <style>
    :root {
      color-scheme: light dark;
      supported-color-schemes: light dark;
    }
    body {
      margin: 0;
      padding: 0;
      -webkit-text-size-adjust: 100%;
      -ms-text-size-adjust: 100%;
    }
    @media (prefers-color-scheme: dark) {
      .em-body, .em-outer {
        background-color: #090b0f !important;
        color: #edf1f7 !important;
      }
      .em-card {
        background-color: #10141c !important;
        border-color: #465368 !important;
      }
      .em-accent-bar {
        background-color: #5ce1e6 !important;
      }
      .em-kicker {
        color: #5ce1e6 !important;
      }
      .em-heading {
        color: #edf1f7 !important;
      }
      .em-text {
        color: #adb8c8 !important;
      }
      .em-muted {
        color: #8b98ab !important;
      }
      .em-quote {
        background-color: #151b26 !important;
        border-color: #5ce1e6 !important;
        color: #edf1f7 !important;
      }
      .em-divider {
        border-color: #263042 !important;
      }
      .em-btn {
        background-color: #5ce1e6 !important;
        color: #071619 !important;
        border-color: #5ce1e6 !important;
      }
      .em-btn-secondary {
        background-color: #151b26 !important;
        color: #edf1f7 !important;
        border-color: #465368 !important;
      }
      .em-link {
        color: #5ce1e6 !important;
      }
    }
  </style>
</head>
<body class="em-body" style="margin:0;padding:0;background-color:#f3f6fa;color:#111827;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;">
  <div style="display:none;max-height:0;overflow:hidden;opacity:0;font-size:1px;line-height:1px;color:transparent;">{{ .Preheader }}</div>
  <table role="presentation" class="em-outer" width="100%" cellpadding="0" cellspacing="0" border="0" style="width:100%;background-color:#f3f6fa;">
    <tr>
      <td align="center" style="padding:28px 16px;">
        <table role="presentation" class="em-card" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:560px;width:100%;background-color:#ffffff;border:1px solid #d5dde8;border-radius:10px;overflow:hidden;">
          <tr>
            <td class="em-accent-bar" style="height:4px;line-height:4px;font-size:4px;background-color:#0e7490;">&nbsp;</td>
          </tr>
          <tr>
            <td style="padding:28px 28px 24px 28px;">
              <p class="em-kicker" style="margin:0 0 10px 0;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;font-weight:600;letter-spacing:0.08em;color:#0e7490;text-transform:uppercase;">{{ .Kicker }}</p>
              <h1 class="em-heading" style="margin:0 0 14px 0;font-size:22px;line-height:1.25;font-weight:700;color:#111827;">{{ .Heading }}</h1>
              <p class="em-text" style="margin:0 0 18px 0;font-size:15px;line-height:1.6;color:#334155;">{{ .Intro }}</p>

              <p class="em-muted" style="margin:0 0 4px 0;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11px;letter-spacing:0.06em;text-transform:uppercase;color:#64748b;">{{ .MetaLabel }}</p>
              <p style="margin:0 0 18px 0;font-size:14px;line-height:1.5;word-break:break-all;">
                <a class="em-link" href="{{ .MetaValue }}" style="color:#0e7490;text-decoration:underline;">{{ .MetaValue }}</a>
              </p>

              <p class="em-muted" style="margin:0 0 6px 0;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11px;letter-spacing:0.06em;text-transform:uppercase;color:#64748b;">{{ .QuoteLabel }}</p>
              <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 22px 0;">
                <tr>
                  <td class="em-quote" style="padding:12px 16px;background-color:#f8fafc;border-left:3px solid #0e7490;border-radius:0 6px 6px 0;font-size:14px;line-height:1.6;color:#1e293b;white-space:pre-wrap;word-break:break-word;">{{ .QuoteText }}</td>
                </tr>
              </table>

              <table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 20px 0;">
                <tr>
                  <td style="padding-right:10px;padding-bottom:8px;">
                    <a class="em-btn" href="{{ .PrimaryURL }}" style="display:inline-block;padding:12px 22px;background-color:#0e7490;color:#ffffff;border:1px solid #0e7490;border-radius:6px;font-size:15px;font-weight:600;text-decoration:none;line-height:1.2;">{{ .PrimaryLabel }}</a>
                  </td>
                  {{- if .SecondaryURL }}
                  <td style="padding-bottom:8px;">
                    <a class="em-btn-secondary" href="{{ .SecondaryURL }}" style="display:inline-block;padding:12px 18px;background-color:#f1f5f9;color:#111827;border:1px solid #cbd5e1;border-radius:6px;font-size:15px;font-weight:600;text-decoration:none;line-height:1.2;">{{ .SecondaryLabel }}</a>
                  </td>
                  {{- end }}
                </tr>
              </table>

              <p class="em-muted" style="margin:0 0 6px 0;font-size:12px;line-height:1.5;color:#64748b;">{{ .FallbackLabel }}</p>
              <p style="margin:0 0 20px 0;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;line-height:1.5;word-break:break-all;">
                <a class="em-link" href="{{ .PrimaryURL }}" style="color:#0e7490;text-decoration:underline;">{{ .PrimaryURL }}</a>
              </p>

              <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
                <tr>
                  <td class="em-divider" style="border-top:1px solid #e2e8f0;padding-top:16px;">
                    <p class="em-muted" style="margin:0 0 4px 0;font-size:12px;line-height:1.5;color:#64748b;">{{ .FooterNote }}</p>
                    <p class="em-muted" style="margin:0;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11px;color:#64748b;">{{ .SiteName }}</p>
                  </td>
                </tr>
              </table>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>
`))

// DPRK / Juche-themed light/dark-adaptive HTML email template for kcna.ondralinek.cz:
// - Includes full-width 5-stripe DPRK flag bars (blue / white / red / white / blue) at top and bottom.
// - Renders the DPRK national flag (Ramhongsaek Konghwagukki: blue bands, white fimbriations, wide red
//   band with white circular disc and red five-pointed star) in pure Gmail/Apple-Mail/Outlook-safe HTML
//   tables with zero external images (never blocked by email clients, crisp at any DPI).
// - Preserves flag colors in dark mode while adapting card/text/surface tokens cleanly.
var dprkEmailHTMLTmpl = htmltmpl.Must(htmltmpl.New("email-dprk").Parse(`<!DOCTYPE html>
<html lang="{{ .Lang }}" xmlns="http://www.w3.org/1999/xhtml">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="color-scheme" content="light dark">
  <meta name="supported-color-schemes" content="light dark">
  <title>{{ .Heading }}</title>
  <style>
    :root {
      color-scheme: light dark;
      supported-color-schemes: light dark;
    }
    body {
      margin: 0;
      padding: 0;
      -webkit-text-size-adjust: 100%;
      -ms-text-size-adjust: 100%;
    }
    @media (prefers-color-scheme: dark) {
      .em-body, .em-outer {
        background-color: #12141a !important;
        color: #f0eeea !important;
      }
      .em-card {
        background-color: #181b22 !important;
        border-color: #2b303a !important;
      }
      .em-flag-blue {
        background-color: #024fa2 !important;
      }
      .em-flag-white {
        background-color: #ffffff !important;
      }
      .em-flag-red {
        background-color: #ed1c27 !important;
      }
      .em-flag-disc {
        background-color: #ffffff !important;
        color: #ed1c27 !important;
      }
      .em-kicker {
        color: #ff6b73 !important;
      }
      .em-heading {
        color: #f0eeea !important;
      }
      .em-text {
        color: #cfd3da !important;
      }
      .em-muted {
        color: #98a0ad !important;
      }
      .em-quote {
        background-color: #1f232d !important;
        border-color: #ef3a45 !important;
        color: #f0eeea !important;
      }
      .em-divider {
        border-color: #2b303a !important;
      }
      .em-btn {
        background-color: #ef3a45 !important;
        color: #ffffff !important;
        border-color: #ef3a45 !important;
      }
      .em-link {
        color: #6ba8ea !important;
      }
      .em-slogan {
        color: #e8c161 !important;
      }
    }
  </style>
</head>
<body class="em-body" style="margin:0;padding:0;background-color:#f2ede4;color:#14161a;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;">
  <div style="display:none;max-height:0;overflow:hidden;opacity:0;font-size:1px;line-height:1px;color:transparent;">{{ .Preheader }}</div>
  <table role="presentation" class="em-outer" width="100%" cellpadding="0" cellspacing="0" border="0" style="width:100%;background-color:#f2ede4;">
    <tr>
      <td align="center" style="padding:28px 16px;">
        <table role="presentation" class="em-card" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:560px;width:100%;background-color:#ffffff;border:1px solid #dfd7c8;border-radius:6px;overflow:hidden;">
          <!-- Top 5-stripe DPRK flag bar -->
          <tr><td class="em-flag-blue" style="height:3px;line-height:3px;font-size:1px;background-color:#024fa2;">&nbsp;</td></tr>
          <tr><td class="em-flag-white" style="height:2px;line-height:2px;font-size:1px;background-color:#ffffff;">&nbsp;</td></tr>
          <tr><td class="em-flag-red" style="height:6px;line-height:6px;font-size:1px;background-color:#ed1c27;">&nbsp;</td></tr>
          <tr><td class="em-flag-white" style="height:2px;line-height:2px;font-size:1px;background-color:#ffffff;">&nbsp;</td></tr>
          <tr><td class="em-flag-blue" style="height:3px;line-height:3px;font-size:1px;background-color:#024fa2;">&nbsp;</td></tr>

          <tr>
            <td style="padding:26px 28px 24px 28px;">
              <!-- Header with rendered DPRK national flag + kicker -->
              <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 16px 0;">
                <tr>
                  <td width="88" valign="middle" style="padding-right:14px;">
                    <table role="img" aria-label="Vlajka Korejské lidově demokratické republiky" width="76" cellpadding="0" cellspacing="0" border="0" style="width:76px;border:1px solid #c9c0b1;border-radius:2px;overflow:hidden;">
                      <tr><td class="em-flag-blue" style="height:6px;line-height:6px;font-size:1px;background-color:#024fa2;">&nbsp;</td></tr>
                      <tr><td class="em-flag-white" style="height:2px;line-height:2px;font-size:1px;background-color:#ffffff;">&nbsp;</td></tr>
                      <tr>
                        <td class="em-flag-red" style="height:22px;background-color:#ed1c27;padding:2px 0 2px 13px;vertical-align:middle;">
                          <div class="em-flag-disc" style="width:18px;height:18px;line-height:18px;border-radius:50%;background-color:#ffffff;color:#ed1c27;font-family:Georgia,'Times New Roman',serif;font-size:14px;font-weight:bold;text-align:center;">&#9733;</div>
                        </td>
                      </tr>
                      <tr><td class="em-flag-white" style="height:2px;line-height:2px;font-size:1px;background-color:#ffffff;">&nbsp;</td></tr>
                      <tr><td class="em-flag-blue" style="height:6px;line-height:6px;font-size:1px;background-color:#024fa2;">&nbsp;</td></tr>
                    </table>
                  </td>
                  <td valign="middle">
                    <p class="em-kicker" style="margin:0 0 3px 0;font-size:11px;font-weight:800;letter-spacing:0.12em;color:#d81f2a;text-transform:uppercase;">{{ .Kicker }}</p>
                    <p class="em-muted" style="margin:0;font-family:Georgia,'Palatino Linotype',serif;font-size:13px;font-style:italic;color:#6b7280;">{{ .SiteName }} · Pjongjang / Praha</p>
                  </td>
                </tr>
              </table>

              <h1 class="em-heading" style="margin:0 0 12px 0;font-family:Georgia,'Palatino Linotype','Times New Roman',serif;font-size:24px;line-height:1.22;font-weight:700;color:#14161a;">{{ .Heading }}</h1>
              <p class="em-text" style="margin:0 0 18px 0;font-size:15px;line-height:1.65;color:#33383f;">{{ .Intro }}</p>

              <p class="em-muted" style="margin:0 0 4px 0;font-size:11px;font-weight:700;letter-spacing:0.1em;text-transform:uppercase;color:#6b7280;">{{ .MetaLabel }}</p>
              <p style="margin:0 0 18px 0;font-size:14px;line-height:1.5;word-break:break-all;">
                <a class="em-link" href="{{ .MetaValue }}" style="color:#0b4b8f;text-decoration:underline;">{{ .MetaValue }}</a>
              </p>

              <p class="em-muted" style="margin:0 0 6px 0;font-size:11px;font-weight:700;letter-spacing:0.1em;text-transform:uppercase;color:#6b7280;">{{ .QuoteLabel }}</p>
              <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 22px 0;">
                <tr>
                  <td class="em-quote" style="padding:12px 16px;background-color:#faf7f2;border-left:4px solid #d81f2a;border-radius:0 4px 4px 0;font-family:Georgia,'Palatino Linotype',serif;font-size:15px;line-height:1.65;color:#14161a;white-space:pre-wrap;word-break:break-word;">{{ .QuoteText }}</td>
                </tr>
              </table>

              <table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 20px 0;">
                <tr>
                  <td style="padding-bottom:8px;">
                    <a class="em-btn" href="{{ .PrimaryURL }}" style="display:inline-block;padding:13px 22px;background-color:#d81f2a;color:#ffffff;border:1px solid #a5121b;border-radius:4px;font-size:15px;font-weight:700;letter-spacing:0.03em;text-decoration:none;line-height:1.2;">{{ .PrimaryLabel }}</a>
                  </td>
                </tr>
              </table>

              <p class="em-muted" style="margin:0 0 6px 0;font-size:12px;line-height:1.5;color:#6b7280;">{{ .FallbackLabel }}</p>
              <p style="margin:0 0 20px 0;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;line-height:1.5;word-break:break-all;">
                <a class="em-link" href="{{ .PrimaryURL }}" style="color:#0b4b8f;text-decoration:underline;">{{ .PrimaryURL }}</a>
              </p>

              <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
                <tr>
                  <td class="em-divider" style="border-top:1px solid #e4ded3;padding-top:16px;">
                    <p class="em-muted" style="margin:0 0 6px 0;font-size:12px;line-height:1.5;color:#6b7280;">{{ .FooterNote }}</p>
                    <p class="em-slogan" style="margin:0;font-size:11px;font-weight:800;letter-spacing:0.14em;text-transform:uppercase;color:#d81f2a;">&#9733; DŽUČE JE VĚČNÉ! &#9733; {{ .SiteName }}</p>
                  </td>
                </tr>
              </table>
            </td>
          </tr>

          <!-- Bottom 5-stripe DPRK flag bar -->
          <tr><td class="em-flag-blue" style="height:3px;line-height:3px;font-size:1px;background-color:#024fa2;">&nbsp;</td></tr>
          <tr><td class="em-flag-white" style="height:2px;line-height:2px;font-size:1px;background-color:#ffffff;">&nbsp;</td></tr>
          <tr><td class="em-flag-red" style="height:6px;line-height:6px;font-size:1px;background-color:#ed1c27;">&nbsp;</td></tr>
          <tr><td class="em-flag-white" style="height:2px;line-height:2px;font-size:1px;background-color:#ffffff;">&nbsp;</td></tr>
          <tr><td class="em-flag-blue" style="height:3px;line-height:3px;font-size:1px;background-color:#024fa2;">&nbsp;</td></tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>
`))

func sanitizeHeader(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	return strings.TrimSpace(s)
}

func encodeHeaderUTF8(s string) string {
	for _, r := range s {
		if r > 127 {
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
