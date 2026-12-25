package app

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"sync"

	"github.com/SwathiMystery/veil/internal/config"
	"github.com/SwathiMystery/veil/internal/mail"
	"github.com/SwathiMystery/veil/internal/mail/ingress/smtp"
)

// startSMTP builds the port 25 listener of section 7.4, binds it now (so a
// port in use fails the boot with a clear message) and serves it on a
// goroutine tracked by wg.
func startSMTP(cfg config.Config, pipeline mail.Pipeline, log *slog.Logger, wg *sync.WaitGroup) (*smtp.Server, net.Listener, error) {
	tlsCfg, err := smtpTLS(cfg)
	if err != nil {
		return nil, nil, err
	}
	hostname := cfg.SMTPHostname
	if hostname == "" {
		hostname = publicHost(cfg)
	}
	srv, err := smtp.New(smtp.Options{
		Addr:      cfg.SMTPListen,
		Hostname:  hostname,
		TLSConfig: tlsCfg,
		Pipeline:  pipeline,
		Logger:    log,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("app: smtp listener: %w", err)
	}
	ln, err := net.Listen("tcp", cfg.SMTPListen)
	if err != nil {
		return nil, nil, fmt.Errorf("app: smtp listen %s: %w", cfg.SMTPListen, err)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		log.Info("smtp listening", "addr", ln.Addr().String(), "hostname", hostname, "starttls", tlsCfg != nil)
		if err := srv.Serve(ln); err != nil {
			log.Error("smtp listener stopped", "err", err)
		}
	}()
	return srv, ln, nil
}

// smtpTLS returns the STARTTLS configuration for the SMTP listener: the
// same certificate files as HTTPS, reloaded on every handshake so a renewed
// certificate is picked up without a restart. With acme_host the HTTPS
// certificate belongs to the autocert manager inside the HTTP server and is
// issued for the web host, not the MX host, so the SMTP listener runs
// without STARTTLS in that mode (spec silent; the setup docs should say
// "use tls_cert and tls_key for STARTTLS on 25").
func smtpTLS(cfg config.Config) (*tls.Config, error) {
	if cfg.TLSCert == "" || cfg.TLSKey == "" {
		return nil, nil
	}
	if _, err := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey); err != nil {
		return nil, fmt.Errorf("app: smtp tls certificate: %w", err)
	}
	certFile, keyFile := cfg.TLSCert, cfg.TLSKey
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			c, err := tls.LoadX509KeyPair(certFile, keyFile)
			if err != nil {
				return nil, err
			}
			return &c, nil
		},
	}, nil
}
