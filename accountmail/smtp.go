// Package accountmail delivers account messages over authenticated TLS SMTP.
package accountmail

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net"
	"net/mail"
	"strings"
	"time"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
	"github.com/mr-karan/authkit/account"
)

// SMTPConfig configures an authenticated TLS SMTP relay.
type SMTPConfig struct {
	// Addr is the relay host:port.
	Addr string
	// From is the bare sender mailbox address.
	From string
	// Username and Password must both be set, or both left empty for a trusted
	// unauthenticated relay.
	Username string
	Password string
	// ImplicitTLS enables TLS from connect (typically port 465). Otherwise
	// STARTTLS is mandatory.
	ImplicitTLS bool
	// Timeout bounds each delivery attempt. Zero defaults to 15 seconds.
	Timeout time.Duration
	// RootCAs optionally supplies trusted certificate roots. Nil uses system roots.
	RootCAs *x509.CertPool
	// Now returns the current time for the Date header. Nil defaults to time.Now.
	Now func() time.Time
}

func (SMTPConfig) String() string       { return "[private SMTP config]" }
func (SMTPConfig) GoString() string     { return "[private SMTP config]" }
func (SMTPConfig) LogValue() slog.Value { return slog.StringValue("[private SMTP config]") }
func (SMTPConfig) MarshalJSON() ([]byte, error) {
	return nil, errors.New("accountmail: private SMTP config")
}

// SMTP connects to a fixed relay. Construct it with NewSMTP.
type SMTP struct {
	addr, host, from, user, password string
	implicit                         bool
	timeout                          time.Duration
	roots                            *x509.CertPool
	now                              func() time.Time
}

func (*SMTP) String() string               { return "[private SMTP relay]" }
func (*SMTP) GoString() string             { return "[private SMTP relay]" }
func (*SMTP) LogValue() slog.Value         { return slog.StringValue("[private SMTP relay]") }
func (*SMTP) MarshalJSON() ([]byte, error) { return nil, errors.New("accountmail: private SMTP relay") }

func mailbox(s string) bool {
	a, err := mail.ParseAddress(s)
	return err == nil && a.Name == "" && a.Address == s && len(s) <= 254 &&
		strings.IndexFunc(s, func(r rune) bool { return r < 33 || r > 126 }) < 0
}

// NewSMTP validates cfg and returns a relay client.
func NewSMTP(cfg SMTPConfig) (*SMTP, error) {
	host, port, err := net.SplitHostPort(cfg.Addr)
	if err != nil || host == "" || port == "" || !mailbox(cfg.From) ||
		(cfg.Username == "") != (cfg.Password == "") || cfg.Timeout < 0 {
		return nil, errors.New("accountmail: invalid relay settings")
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &SMTP{
		addr:     cfg.Addr,
		host:     host,
		from:     cfg.From,
		user:     cfg.Username,
		password: cfg.Password,
		implicit: cfg.ImplicitTLS,
		timeout:  cmp.Or(cfg.Timeout, 15*time.Second),
		roots:    cfg.RootCAs,
		now:      now,
	}, nil
}

func deliveryErr(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", account.ErrDelivery, err)
	}
	return account.ErrDelivery
}

// Send opens one TLS connection per message. Errors wrap account.ErrDelivery
// (and ctx.Err() on cancellation or timeout) and contain no relay text.
func (s *SMTP) Send(ctx context.Context, m account.Message) error {
	if !mailbox(m.To) || strings.ContainsAny(m.Subject, "\r\n") {
		return account.ErrDelivery
	}
	if ctx.Err() != nil {
		return deliveryErr(ctx)
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", s.addr)
	if err != nil {
		return deliveryErr(ctx)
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
			return deliveryErr(ctx)
		}
	}
	defer c.Close()
	if s.user != "" && c.Auth(sasl.NewPlainClient("", s.user, s.password)) != nil {
		return deliveryErr(ctx)
	}
	_, domain, _ := strings.Cut(s.from, "@")
	body := strings.ReplaceAll(strings.ReplaceAll(m.Body, "\r\n", "\n"), "\n", "\r\n")
	data := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\n"+
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n",
		s.from, m.To, mime.QEncoding.Encode("utf-8", m.Subject), s.now().Format(time.RFC1123Z), rand.Text(), domain, body)
	if c.SendMail(s.from, []string{m.To}, strings.NewReader(data)) != nil {
		return deliveryErr(ctx)
	}
	_ = c.Quit()
	return nil
}
