// Package accountmail delivers account messages over authenticated TLS SMTP.
package accountmail

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/mail"
	"strings"
	"time"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
	"github.com/mr-karan/authkit/account"
)

// SMTP connects to a fixed relay. Construct it with NewSMTP.
type SMTP struct {
	addr, host, from, user, password string
	implicit                         bool
	roots                            *x509.CertPool
}

func (*SMTP) String() string   { return "[private SMTP relay]" }
func (*SMTP) GoString() string { return "[private SMTP relay]" }

func mailbox(s string) bool {
	a, err := mail.ParseAddress(s)
	return err == nil && a.Name == "" && a.Address == s && len(s) <= 254 &&
		strings.IndexFunc(s, func(r rune) bool { return r < 33 || r > 126 }) < 0
}

// NewSMTP requires host:port and a bare sender address. Set implicitTLS for
// TLS from connect (typically port 465). Otherwise STARTTLS is mandatory.
// Leave both credentials empty only for a trusted unauthenticated relay.
func NewSMTP(addr, from, username, password string, implicitTLS bool) (*SMTP, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || port == "" || !mailbox(from) || (username == "") != (password == "") {
		return nil, errors.New("accountmail: invalid relay settings")
	}
	return &SMTP{addr: addr, host: host, from: from, user: username, password: password, implicit: implicitTLS}, nil
}

// Send opens one TLS connection per message. Errors contain no relay text.
func (s *SMTP) Send(ctx context.Context, m account.Message) error {
	if !mailbox(m.To) || strings.ContainsAny(m.Subject, "\r\n") {
		return account.ErrDelivery
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", s.addr)
	if err != nil {
		return account.ErrDelivery
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	cfg := &tls.Config{ServerName: s.host, RootCAs: s.roots, MinVersion: tls.VersionTLS12}
	var c *smtp.Client
	if s.implicit {
		c = smtp.NewClient(tls.Client(conn, cfg))
	} else {
		c, err = smtp.NewClientStartTLS(conn, cfg)
		if err != nil {
			return account.ErrDelivery
		}
	}
	defer c.Close()
	if s.user != "" && c.Auth(sasl.NewPlainClient("", s.user, s.password)) != nil {
		return account.ErrDelivery
	}
	_, domain, _ := strings.Cut(s.from, "@")
	body := strings.ReplaceAll(strings.ReplaceAll(m.Body, "\r\n", "\n"), "\n", "\r\n")
	data := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\n"+
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n",
		s.from, m.To, mime.QEncoding.Encode("utf-8", m.Subject), time.Now().Format(time.RFC1123Z), rand.Text(), domain, body)
	if c.SendMail(s.from, []string{m.To}, strings.NewReader(data)) != nil {
		return account.ErrDelivery
	}
	_ = c.Quit()
	return nil
}
