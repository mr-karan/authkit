package accountmail

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/mr-karan/authkit/account"
)

// All connections stay on loopback. The fake relay accepts one synthetic mail.
func TestRelay(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	cert := server.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	server.Close()
	fixedNow := time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC)
	wantDate := "Date: " + fixedNow.Format(time.RFC1123Z)

	for _, mode := range []string{"implicit", "starttls", "no-tls"} {
		t.Run(mode, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			handled := make(chan bool, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					handled <- false
					return
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
				p := textproto.NewConn(c)
				if mode == "implicit" {
					p = textproto.NewConn(tc)
				}
				_ = p.PrintfLine("220 test")
				if _, err = p.ReadLine(); err != nil {
					handled <- false
					return
				}
				if mode == "no-tls" {
					_ = p.PrintfLine("250 test")
					_, err = p.ReadLine()
					handled <- err != nil
					return
				}
				if mode == "starttls" {
					_ = p.PrintfLine("250-test")
					_ = p.PrintfLine("250 STARTTLS")
					if l, _ := p.ReadLine(); l != "STARTTLS" {
						handled <- false
						return
					}
					_ = p.PrintfLine("220 go ahead")
					p = textproto.NewConn(tc)
					if _, err = p.ReadLine(); err != nil {
						handled <- false
						return
					}
				}
				_ = p.PrintfLine("250-test")
				_ = p.PrintfLine("250 AUTH PLAIN")
				for _, step := range [][2]string{{"AUTH PLAIN", "235 ok"}, {"MAIL FROM:<accounts@example.org>", "250 ok"}, {"RCPT TO:<person@example.org>", "250 ok"}, {"DATA", "354 go ahead"}} {
					line, err := p.ReadLine()
					if err != nil || !strings.HasPrefix(line, step[0]) {
						handled <- false
						return
					}
					_ = p.PrintfLine("%s", step[1])
				}
				data, err := p.ReadDotBytes()
				_ = p.PrintfLine("250 delivered")
				_, _ = p.ReadLine()
				_ = p.PrintfLine("221 closing")
				body := string(data)
				handled <- err == nil &&
					strings.Contains(body, "Subject: Account invitation\n") &&
					strings.Contains(body, wantDate) &&
					strings.Contains(body, "example message")
			}()
			password := rand.Text()
			relay, err := NewSMTP(SMTPConfig{
				Addr:        ln.Addr().String(),
				From:        "accounts@example.org",
				Username:    "test",
				Password:    password,
				ImplicitTLS: mode == "implicit",
				Timeout:     5 * time.Second,
				RootCAs:     roots,
				Now:         func() time.Time { return fixedNow },
			})
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(fmt.Sprintf("%v %#v", relay, relay), password) {
				t.Fatal("credentials in relay formatting")
			}
			err = relay.Send(t.Context(), account.Message{To: "person@example.org", Subject: "Account invitation", Body: "example message"})
			if mode == "no-tls" && (!errors.Is(err, account.ErrDelivery) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) || mode != "no-tls" && err != nil {
				t.Fatal("unexpected delivery outcome", err)
			}
			select {
			case ok := <-handled:
				if !ok {
					t.Fatal("unexpected SMTP conversation")
				}
			case <-time.After(6 * time.Second):
				t.Fatal("relay timed out")
			}
		})
	}
}

func TestInvalidInput(t *testing.T) {
	for _, cfg := range []SMTPConfig{
		{Addr: "localhost:465", From: "sender@example.org\nTo: injected@example.org", ImplicitTLS: true},
		{Addr: "badaddr", From: "sender@example.org", ImplicitTLS: true},
		{Addr: "localhost:465", From: "sender@example.org", Username: "u"},
		{Addr: "localhost:465", From: "sender@example.org", Password: "p"},
		{Addr: "localhost:465", From: "sender@example.org", Timeout: -time.Second},
	} {
		if _, err := NewSMTP(cfg); err == nil {
			t.Fatalf("accepted invalid config %+v", cfg)
		}
	}
	s, err := NewSMTP(SMTPConfig{Addr: "localhost:465", From: "sender@example.org", ImplicitTLS: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Send(context.Background(), account.Message{To: "user@example.org", Subject: "Hello\r\nBcc: injected@example.org"}); !errors.Is(err, account.ErrDelivery) {
		t.Fatal("invalid header")
	}
	secret := rand.Text()
	cfg := SMTPConfig{Addr: "localhost:465", From: "sender@example.org", Username: "u", Password: secret, ImplicitTLS: true}
	if _, err := json.Marshal(cfg); err == nil {
		t.Fatal("SMTPConfig allowed JSON marshaling")
	}
	if _, err := json.Marshal(s); err == nil {
		t.Fatal("SMTP allowed JSON marshaling")
	}
	if strings.Contains(cfg.LogValue().String()+s.LogValue().String(), secret) {
		t.Fatal("LogValue leaked SMTP password")
	}
}

func TestSendCanceledAndTimeout(t *testing.T) {
	msg := account.Message{To: "person@example.org", Subject: "Account invitation", Body: "example message"}

	t.Run("before-dial", func(t *testing.T) {
		relay, err := NewSMTP(SMTPConfig{Addr: "127.0.0.1:1", From: "accounts@example.org"})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		err = relay.Send(ctx, msg)
		if !errors.Is(err, account.ErrDelivery) || !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want errors matching ErrDelivery and context.Canceled", err)
		}
	})

	t.Run("in-flight-cancel", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		accepted := make(chan struct{})
		done := make(chan struct{})
		defer close(done)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			close(accepted)
			<-done
		}()
		relay, err := NewSMTP(SMTPConfig{Addr: ln.Addr().String(), From: "accounts@example.org", Timeout: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() {
			<-accepted
			cancel()
		}()
		err = relay.Send(ctx, msg)
		if !errors.Is(err, account.ErrDelivery) || !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want errors matching ErrDelivery and context.Canceled", err)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		done := make(chan struct{})
		defer close(done)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			<-done
		}()
		relay, err := NewSMTP(SMTPConfig{Addr: ln.Addr().String(), From: "accounts@example.org", Timeout: 50 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		err = relay.Send(t.Context(), msg)
		if !errors.Is(err, account.ErrDelivery) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("got %v, want errors matching ErrDelivery and context.DeadlineExceeded", err)
		}
	})
}
