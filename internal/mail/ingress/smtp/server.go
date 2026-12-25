// Package smtp is the native SMTP ingress of docs/SPEC.md section 7.4: a
// go-smtp server for port 25 that answers RCPT synchronously through the
// mail.Pipeline, reads DATA up to the 25 MiB cap and returns 250 only after
// every recipient's message row is committed.
//
// The listener never registers AUTH (the session is not an smtp.AuthSession),
// so it cannot relay for strangers. Per IP connection limits (10 concurrent,
// 60 per minute) are enforced at accept time with a 421 reply.
//
// Wiring (cmd/veil serve):
//
//	srv, err := ingress.New(ingress.Options{Addr: cfg.SMTPListen, Hostname: cfg.SMTPHostname,
//	    TLSConfig: tlsCfg, Pipeline: pipeline, Logger: log})
//	go srv.ListenAndServe()
//	defer srv.Shutdown(ctx)
package smtp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	gosmtp "github.com/emersion/go-smtp"

	"github.com/SwathiMystery/veil/internal/mail"
)

// Defaults from sections 4.7 and 7.4.
const (
	DefaultMaxConnsPerIP   = 10
	DefaultConnsPerMinute  = 60
	DefaultReadTimeout     = 60 * time.Second
	DefaultWriteTimeout    = 60 * time.Second
	DefaultHandleTimeout   = 2 * time.Minute
	DefaultMaxMessageBytes = mail.MaxMessageBytes
	DefaultMaxRecipients   = mail.MaxRecipients
	DefaultMaxHeaderLines  = mail.MaxHeaderLines
)

// Resolver answers RCPT. mail.Pipeline satisfies it.
type Resolver interface {
	ResolveRecipient(ctx context.Context, address string) (mail.Target, mail.Decision, string)
}

// Handler takes a complete message for one recipient. mail.Pipeline satisfies it.
type Handler interface {
	Handle(ctx context.Context, in mail.Inbound) (mail.Decision, string, error)
}

// Options configure the listener. Pipeline is required; it is split into
// Resolver and Handler so tests can fake each half.
type Options struct {
	// Addr is the listen address, for example ":2525". Empty with Serve.
	Addr string
	// Hostname is the EHLO domain (smtp_hostname). Defaults to "localhost".
	Hostname string
	// TLSConfig enables STARTTLS when set (same certificate as HTTPS).
	TLSConfig *tls.Config
	// Pipeline is the mail core. Required unless Resolver and Handler are set.
	Pipeline mail.Pipeline
	// Resolver and Handler override the two halves of Pipeline.
	Resolver Resolver
	Handler  Handler
	Logger   *slog.Logger

	// Limits. Zero means the default above; a negative MaxConnsPerIP or
	// ConnsPerMinute disables that limit.
	MaxMessageBytes int64
	MaxRecipients   int
	MaxHeaderLines  int
	MaxConnsPerIP   int
	ConnsPerMinute  int
	ReadTimeout     time.Duration
	WriteTimeout    time.Duration
	// HandleTimeout bounds the pipeline work for one DATA command.
	HandleTimeout time.Duration
}

// Server is the port 25 listener.
type Server struct {
	opts     Options
	resolver Resolver
	handler  Handler
	log      *slog.Logger
	srv      *gosmtp.Server
	lim      *ipLimiter

	mu sync.Mutex
	ln net.Listener
}

// New validates the options and builds the server. Nothing listens until
// Serve or ListenAndServe is called.
func New(opts Options) (*Server, error) {
	res, han := opts.Resolver, opts.Handler
	if res == nil && opts.Pipeline != nil {
		res = opts.Pipeline
	}
	if han == nil && opts.Pipeline != nil {
		han = opts.Pipeline
	}
	if res == nil || han == nil {
		return nil, errors.New("ingress/smtp: Pipeline (or Resolver and Handler) is required")
	}
	if opts.Hostname == "" {
		opts.Hostname = "localhost"
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.MaxMessageBytes <= 0 {
		opts.MaxMessageBytes = DefaultMaxMessageBytes
	}
	if opts.MaxRecipients <= 0 {
		opts.MaxRecipients = DefaultMaxRecipients
	}
	if opts.MaxHeaderLines <= 0 {
		opts.MaxHeaderLines = DefaultMaxHeaderLines
	}
	if opts.MaxConnsPerIP == 0 {
		opts.MaxConnsPerIP = DefaultMaxConnsPerIP
	}
	if opts.ConnsPerMinute == 0 {
		opts.ConnsPerMinute = DefaultConnsPerMinute
	}
	if opts.ReadTimeout <= 0 {
		opts.ReadTimeout = DefaultReadTimeout
	}
	if opts.WriteTimeout <= 0 {
		opts.WriteTimeout = DefaultWriteTimeout
	}
	if opts.HandleTimeout <= 0 {
		opts.HandleTimeout = DefaultHandleTimeout
	}

	s := &Server{opts: opts, resolver: res, handler: han, log: opts.Logger.With("component", "ingress/smtp")}
	s.lim = newIPLimiter(opts.MaxConnsPerIP, opts.ConnsPerMinute, time.Minute)

	srv := gosmtp.NewServer(backend{s: s})
	srv.Addr = opts.Addr
	srv.Domain = opts.Hostname
	srv.TLSConfig = opts.TLSConfig
	srv.MaxMessageBytes = opts.MaxMessageBytes
	srv.MaxRecipients = opts.MaxRecipients
	srv.ReadTimeout = opts.ReadTimeout
	srv.WriteTimeout = opts.WriteTimeout
	srv.AllowInsecureAuth = false
	srv.EnableSMTPUTF8 = true
	srv.ErrorLog = slogPrinter{s.log}
	s.srv = srv
	return s, nil
}

// ListenAndServe listens on Options.Addr and serves until Shutdown or Close.
func (s *Server) ListenAndServe() error {
	if s.opts.Addr == "" {
		return errors.New("ingress/smtp: Addr is empty")
	}
	ln, err := net.Listen("tcp", s.opts.Addr)
	if err != nil {
		return fmt.Errorf("ingress/smtp: listen %s: %w", s.opts.Addr, err)
	}
	return s.Serve(ln)
}

// Serve accepts connections on l (wrapped with the per IP limiter) until the
// server is shut down. It returns nil after Shutdown or Close.
func (s *Server) Serve(l net.Listener) error {
	s.mu.Lock()
	s.ln = l
	s.mu.Unlock()
	ll := &limitListener{Listener: l, lim: s.lim, hostname: s.opts.Hostname, log: s.log}
	err := s.srv.Serve(ll)
	if err != nil && !errors.Is(err, gosmtp.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
		return fmt.Errorf("ingress/smtp: serve: %w", err)
	}
	return nil
}

// Addr is the bound address, or nil before Serve.
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return nil
	}
	return s.ln.Addr()
}

// Shutdown stops accepting and waits for open sessions until ctx is done.
func (s *Server) Shutdown(ctx context.Context) error {
	err := s.srv.Shutdown(ctx)
	s.closeListener()
	if err != nil && !errors.Is(err, gosmtp.ErrServerClosed) {
		return fmt.Errorf("ingress/smtp: shutdown: %w", err)
	}
	return nil
}

// Close stops the listener and drops every connection immediately.
func (s *Server) Close() error {
	err := s.srv.Close()
	s.closeListener()
	if err != nil && !errors.Is(err, gosmtp.ErrServerClosed) {
		return fmt.Errorf("ingress/smtp: close: %w", err)
	}
	return nil
}

// closeListener closes the listener handed to Serve. go-smtp only closes
// listeners it has already started serving, so a Shutdown that races a
// Serve call would otherwise leave the socket open.
func (s *Server) closeListener() {
	s.mu.Lock()
	ln := s.ln
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
}

// slogPrinter adapts slog to the go-smtp Logger interface.
type slogPrinter struct{ log *slog.Logger }

func (p slogPrinter) Printf(format string, v ...any) { p.log.Warn(fmt.Sprintf(format, v...)) }
func (p slogPrinter) Println(v ...any)               { p.log.Warn(fmt.Sprint(v...)) }
