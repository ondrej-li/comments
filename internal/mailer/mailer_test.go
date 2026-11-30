package mailer

import (
	"bufio"
	"context"
	"net"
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
		// net/smtp's default is "EHLO localhost", which Postfix refuses with
		// "504 5.5.2 … need fully-qualified hostname" at RCPT TO.
		if line != "EHLO ondralinek.cz" {
			t.Fatalf("greeting = %q, want EHLO ondralinek.cz", line)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no EHLO line")
	}
	select {
	case msg := <-body:
		if !strings.Contains(msg, "From: comments@ondralinek.cz") || !strings.Contains(msg, "token=abc") {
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
	if got := HeloName("comments@ondralinek.cz"); got != "ondralinek.cz" {
		t.Fatalf("HeloName = %q", got)
	}
	if got := HeloName("not-an-address"); got != "localhost" {
		t.Fatalf("HeloName = %q", got)
	}
}
