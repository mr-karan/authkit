package accountmail

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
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
				handled <- err == nil && strings.Contains(string(data), "Subject: Account invitation\n") && strings.Contains(string(data), "example message")
			}()
			password := rand.Text()
			relay, err := NewSMTP(ln.Addr().String(), "accounts@example.org", "test", password, mode == "implicit")
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(fmt.Sprintf("%v %#v", relay, relay), password) {
				t.Fatal("credentials in relay formatting")
			}
			relay.roots = roots
			err = relay.Send(t.Context(), account.Message{To: "person@example.org", Subject: "Account invitation", Body: "example message"})
			if mode == "no-tls" && err != account.ErrDelivery || mode != "no-tls" && err != nil {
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
	if _, err := NewSMTP("localhost:465", "sender@example.org\nTo: injected@example.org", "", "", true); err == nil {
		t.Fatal("invalid address")
	}
	s, _ := NewSMTP("localhost:465", "sender@example.org", "", "", true)
	if err := s.Send(context.Background(), account.Message{To: "user@example.org", Subject: "Hello\r\nBcc: injected@example.org"}); err != account.ErrDelivery {
		t.Fatal("invalid header")
	}
}
