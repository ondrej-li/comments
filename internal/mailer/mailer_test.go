package mailer

import (
	"bufio"
	"context"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/mail"
	"strings"
	"testing"
	"time"
)

// fakeSMTP accepts one message and reports the greeting line it was sent.
func fakeSMTP(t *testing.T) (addr string, greeting chan string, body chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	greeting = make(chan string, 1)
	body = make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		w := bufio.NewWriter(conn)
		write := func(line string) {
			_, _ = w.WriteString(line + "\r\n")
			_ = w.Flush()
		}
		write("220 mail.ondralinek.cz ESMTP Postfix")
		var data strings.Builder
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if inData {
				if line == ".\r\n" {
					inData = false
					write("250 2.0.0 Ok: queued")
					continue
				}
				data.WriteString(line)
				continue
			}
			upper := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(upper, "EHLO"):
				greeting <- strings.TrimSpace(line)
				write("250-mail.ondralinek.cz")
				write("250 8BITMIME")
			case strings.HasPrefix(upper, "MAIL FROM:"):
				write("250 2.1.0 Ok")
			case strings.HasPrefix(upper, "RCPT TO:"):
				write("250 2.1.5 Ok")
			case upper == "DATA":
				inData = true
				write("354 End data with <CR><LF>.<CR><LF>")
			case upper == "QUIT":
				write("221 2.0.0 Bye")
				body <- data.String()
				return
			default:
				write("250 2.0.0 Ok")
			}
		}
	}()
	return ln.Addr().String(), greeting, body
}

func TestSendMagicLinkGreetsWithAFullyQualifiedName(t *testing.T) {
	addr, greeting, body := fakeSMTP(t)
	sender := &SMTPSender{Addr: addr, Timeout: 5 * time.Second}

	err := sender.SendMagicLink(context.Background(), MagicLinkEmail{
		From:      "comments@ondralinek.cz",
		To:        "someone@example.com",
		SiteName:  "AI — Ondra Linek",
		PostURL:   "https://ai.ondralinek.cz/posts/x/",
		Author:    "Visitor",
		Preview:   "hello",
		MagicLink: "https://comments.ondralinek.cz/v1/verify?token=abc",
		Lang:      "en",
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case line := <-greeting:
		if line != "EHLO ondralinek.cz" {
			t.Fatalf("greeting = %q, want EHLO ondralinek.cz", line)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no EHLO line")
	}
	select {
	case msg := <-body:
		if !strings.Contains(msg, "From: comments@ondralinek.cz") || !strings.Contains(msg, "token=3Dabc") {
			t.Fatalf("unexpected message:\n%s", msg)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no message body")
	}
}

func TestSendMagicLinkUsesAConfiguredHelo(t *testing.T) {
	addr, greeting, _ := fakeSMTP(t)
	sender := &SMTPSender{Addr: addr, Timeout: 5 * time.Second, Helo: "mail.ondralinek.cz"}
	err := sender.SendMagicLink(context.Background(), MagicLinkEmail{
		From: "comments@ondralinek.cz", To: "someone@example.com",
		SiteName: "AI", PostURL: "https://ai.ondralinek.cz/posts/x/",
		Author: "Visitor", Preview: "hello",
		MagicLink: "https://comments.ondralinek.cz/v1/verify?token=abc", Lang: "en",
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case line := <-greeting:
		if line != "EHLO mail.ondralinek.cz" {
			t.Fatalf("greeting = %q", line)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no EHLO line")
	}
}

func TestHeloNameFallsBackToLocalhostOnlyWithoutADomain(t *testing.T) {
	if got := HeloName("noreply@ondralinek.cz"); got != "ondralinek.cz" {
		t.Fatalf("HeloName = %q", got)
	}
	if got := HeloName("Ondra Linek <noreply@ondralinek.cz>"); got != "ondralinek.cz" {
		t.Fatalf("HeloName with display name = %q", got)
	}
	if got := HeloName("not-an-address"); got != "localhost" {
		t.Fatalf("HeloName = %q", got)
	}
}

func extractHTMLPart(t *testing.T, raw string) string {
	t.Helper()
	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("mail.ReadMessage: %v", err)
	}
	_, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil {
		t.Fatalf("ParseMediaType: %v", err)
	}
	mr := multipart.NewReader(msg.Body, params["boundary"])
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("NextPart: %v", err)
		}
		if strings.HasPrefix(p.Header.Get("Content-Type"), "text/html") {
			b, err := io.ReadAll(p)
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			return string(b)
		}
	}
	t.Fatal("missing text/html part")
	return ""
}

func TestBuildMagicLinkMessageKickerPrefix(t *testing.T) {
	neutral, err := BuildMagicLinkMessage(MagicLinkEmail{
		From:      "noreply@ondralinek.cz",
		To:        "reader@example.com",
		SiteName:  "KCNA",
		PostURL:   "https://kcna.ondralinek.cz/p/",
		Author:    "Reader",
		Preview:   "Hello",
		MagicLink: "https://comments.ondralinek.cz/v1/verify?token=1",
		Lang:      "en",
	})
	if err != nil {
		t.Fatal(err)
	}
	neutralHTML := extractHTMLPart(t, neutral)
	if strings.Contains(neutralHTML, "UNIT-01") {
		t.Fatalf("neutral magic-link email unexpectedly contains UNIT-01")
	}
	if !strings.Contains(neutralHTML, ">COMMENT VERIFICATION<") {
		t.Fatalf("neutral magic-link email missing default kicker")
	}

	prefixed, err := BuildMagicLinkMessage(MagicLinkEmail{
		From:         "noreply@ondralinek.cz",
		To:           "reader@example.com",
		SiteName:     "AI — Ondra Linek",
		KickerPrefix: "UNIT-01",
		PostURL:      "https://ai.ondralinek.cz/p/",
		Author:       "Reader",
		Preview:      "Hello",
		MagicLink:    "https://comments.ondralinek.cz/v1/verify?token=1",
		Lang:         "en",
	})
	if err != nil {
		t.Fatal(err)
	}
	prefixedHTML := extractHTMLPart(t, prefixed)
	if !strings.Contains(prefixedHTML, ">UNIT-01 // COMMENT VERIFICATION<") {
		t.Fatalf("prefixed magic-link email missing custom kicker")
	}
}

func TestBuildMagicLinkMessageMultipartAndEscaping(t *testing.T) {
	raw, err := BuildMagicLinkMessage(MagicLinkEmail{
		From:      "comments@ondralinek.cz",
		To:        "ctenar@example.cz",
		SiteName:  "AI — Ondra Linek",
		PostURL:   "https://ai.ondralinek.cz/cs/posts/end-of-encryption/",
		Author:    `Jan <script>alert(1)</script>`,
		Preview:   `Skvělý text & <b>bold</b>`,
		MagicLink: "https://comments.ondralinek.cz/v1/verify?token=abc.def",
		Lang:      "cs",
	})
	if err != nil {
		t.Fatalf("BuildMagicLinkMessage: %v", err)
	}

	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("mail.ReadMessage: %v", err)
	}
	mediaType, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/alternative" {
		t.Fatalf("expected multipart/alternative, got %q (%v)", mediaType, err)
	}
	if !strings.HasPrefix(msg.Header.Get("Subject"), "=?UTF-8?B?") {
		t.Fatalf("expected RFC 2047 UTF-8 encoded Czech subject, got %q", msg.Header.Get("Subject"))
	}

	mr := multipart.NewReader(msg.Body, params["boundary"])
	var plainPart, htmlPart string
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("NextPart: %v", err)
		}
		bodyBytes, err := io.ReadAll(p)
		if err != nil {
			t.Fatalf("read part: %v", err)
		}
		ct := p.Header.Get("Content-Type")
		if strings.HasPrefix(ct, "text/plain") {
			plainPart = string(bodyBytes)
		} else if strings.HasPrefix(ct, "text/html") {
			htmlPart = string(bodyBytes)
		}
	}

	if !strings.Contains(plainPart, "https://comments.ondralinek.cz/v1/verify?token=abc.def") {
		t.Fatalf("plain text part missing magic link")
	}
	for _, want := range []string{
		`<meta name="color-scheme" content="light dark">`,
		`<meta name="supported-color-schemes" content="light dark">`,
		`@media (prefers-color-scheme: dark)`,
		`Potvrdit komentář`,
		`&lt;script&gt;alert(1)&lt;/script&gt;`,
	} {
		if !strings.Contains(htmlPart, want) {
			t.Errorf("HTML part missing %q", want)
		}
	}
	if strings.Contains(htmlPart, "<script>alert(1)</script>") {
		t.Fatalf("HTML part failed to escape untrusted script tag")
	}
}

func TestBuildEscalationMessageContainsBothActions(t *testing.T) {
	raw, err := BuildEscalationMessage(EscalationEmail{
		From:        "comments@ondralinek.cz",
		To:          "me@ondralinek.cz",
		SiteName:    "AI — Ondra Linek",
		PostURL:     "https://ai.ondralinek.cz/posts/a/",
		Author:      "Reader",
		Body:        "Borderline comment",
		Reason:      "low confidence",
		ApproveLink: "https://comments.ondralinek.cz/v1/moderate?token=app",
		RejectLink:  "https://comments.ondralinek.cz/v1/moderate?token=rej",
	})
	if err != nil {
		t.Fatalf("BuildEscalationMessage: %v", err)
	}
	if !strings.Contains(raw, "token=3Dapp") || !strings.Contains(raw, "token=3Drej") {
		t.Fatalf("escalation email missing approve/reject links")
	}
}

func TestBuildMagicLinkMessageDPRKThemeAndFlag(t *testing.T) {
	raw, err := BuildMagicLinkMessage(MagicLinkEmail{
		From:         "noreply@ondralinek.cz",
		To:           "soudruh@example.cz",
		SiteName:     "Novinky z KLDR",
		KickerPrefix: "KCNA",
		Theme:        "dprk",
		PostURL:      "https://kcna.ondralinek.cz/2026/11/vedeni-vrchniho-vudce-v-umornem-vedru.html",
		Author:       `Soudruh <img src=x onerror=alert(1)>`,
		Preview:      `Čest práci! Džuče je věčné!`,
		MagicLink:    "https://comments.ondralinek.cz/v1/verify?token=juche.123",
		Lang:         "cs",
	})
	if err != nil {
		t.Fatalf("BuildMagicLinkMessage(dprk): %v", err)
	}

	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("mail.ReadMessage: %v", err)
	}
	dec := new(mime.WordDecoder)
	subj, err := dec.DecodeHeader(msg.Header.Get("Subject"))
	if err != nil {
		t.Fatalf("DecodeHeader(Subject): %v", err)
	}
	if !strings.Contains(subj, "soudružský příspěvek") || !strings.Contains(subj, "Novinky z KLDR") {
		t.Fatalf("unexpected DPRK subject: %q", subj)
	}

	_, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil {
		t.Fatalf("ParseMediaType: %v", err)
	}
	mr := multipart.NewReader(msg.Body, params["boundary"])
	var plainPart, htmlPart string
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("NextPart: %v", err)
		}
		b, _ := io.ReadAll(p)
		if strings.HasPrefix(p.Header.Get("Content-Type"), "text/plain") {
			plainPart = string(b)
		} else if strings.HasPrefix(p.Header.Get("Content-Type"), "text/html") {
			htmlPart = string(b)
		}
	}

	for _, wantPlain := range []string{
		"Čest práci, soudruhu",
		"Džuče je věčné!",
		"https://comments.ondralinek.cz/v1/verify?token=juche.123",
	} {
		if !strings.Contains(plainPart, wantPlain) {
			t.Errorf("DPRK plain text missing %q:\n%s", wantPlain, plainPart)
		}
	}

	for _, wantHTML := range []string{
		`Vlajka Korejské lidově demokratické republiky`,
		`em-flag-disc`,
		`#024fa2`,
		`#ed1c27`,
		`Čest práci, soudruhu!`,
		`Potvrdit soudružský příspěvek`,
		`DŽUČE JE VĚČNÉ!`,
		`&lt;img src=x onerror=alert(1)&gt;`,
	} {
		if !strings.Contains(htmlPart, wantHTML) {
			t.Errorf("DPRK HTML part missing %q", wantHTML)
		}
	}
	if strings.Contains(htmlPart, "<img src=x onerror=alert(1)>") {
		t.Fatalf("DPRK HTML failed to escape untrusted author string")
	}
}
