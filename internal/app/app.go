// Package app is the composition root of veil serve (docs/SPEC.md section
// 3): it builds every feature service on top of the store and the vault,
// hands them to httpapi.Deps, starts the outbox sender, the job ticker and
// the optional SMTP listener, and stops them on shutdown.
//
// The process skeleton (config, store, service key, vault, HTTP server,
// TLS, signals) lives in internal/cli (serve.go). This package plugs into it
// through cli.Wire, so Run is a thin wrapper: install Wire, call cli.Serve.
package app

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/SwathiMystery/veil/internal/alias"
	"github.com/SwathiMystery/veil/internal/audit"
	"github.com/SwathiMystery/veil/internal/auth"
	"github.com/SwathiMystery/veil/internal/backend"
	"github.com/SwathiMystery/veil/internal/backend/cloudflare"
	"github.com/SwathiMystery/veil/internal/backend/native"
	"github.com/SwathiMystery/veil/internal/cli"
	"github.com/SwathiMystery/veil/internal/config"
	"github.com/SwathiMystery/veil/internal/dns"
	"github.com/SwathiMystery/veil/internal/httpapi"
	"github.com/SwathiMystery/veil/internal/identity"
	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/jobs"
	"github.com/SwathiMystery/veil/internal/mail"
	mailauth "github.com/SwathiMystery/veil/internal/mail/auth"
	"github.com/SwathiMystery/veil/internal/mail/egress"
	"github.com/SwathiMystery/veil/internal/mail/ingress/smtp"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/ratelimit"
	"github.com/SwathiMystery/veil/internal/store"
	"github.com/SwathiMystery/veil/internal/vault"
	"github.com/SwathiMystery/veil/internal/web"
)

// Assets is the embedded UI tree (index.html, app.js, app.css, views/).
// A go:embed pattern cannot reach ../../ui from a Go package, so the ui
// directory must export it (ui.Files) and cmd/veil sets this variable.
// While it is nil, Wire falls back to the ui/ directory next to the
// working directory when one exists, and otherwise serves the API only.
var Assets fs.FS

// UIDir is the on disk fallback for Assets (development checkouts).
const UIDir = "ui"

// Install makes veil serve use this package: it assigns cli.Wire.
func Install() { cli.Wire = Wire }

// Run boots the full server with cfg and blocks until ctx is cancelled or a
// termination signal arrives. It is what the serve subcommand ends in.
func Run(ctx context.Context, cfg config.Config) error {
	Install()
	return cli.Serve(ctx, cfg, os.Getenv, os.Stderr)
}

// Options tune Wire beyond the config; tests set them, production uses the
// zero value.
type Options struct {
	// Prober runs DNS lookups for the domain checklist; dns.Default() when
	// nil. Tests pass a stub.
	Prober *dns.Prober
	// CloudflareBaseURL points the Cloudflare client at a test server.
	CloudflareBaseURL string
	// Assets overrides the package level Assets.
	Assets fs.FS
	// Now is the clock; tests override it.
	Now func() time.Time
	// RelayTLSConfig, when set, is the client TLS configuration the relay
	// driver uses instead of the system roots (an in-process relay with a
	// self signed certificate in the integration tests). The relay settings
	// themselves still come from the setting and secret tables.
	RelayTLSConfig *tls.Config
	// LookupTXT replaces the system resolver for DKIM and DMARC lookups of
	// the inbound pipeline (a stub resolver in the integration tests).
	LookupTXT mailauth.LookupTXT
}

// Services is everything Wire built. Tests inspect it; the server only
// needs what landed in httpapi.Deps and the stop function.
type Services struct {
	Store    *store.Store
	Vault    *vault.Vault
	Auth     *auth.Service
	Audit    *audit.Logger
	Limits   *ratelimit.Limits
	Counters *ratelimit.Persistent
	Identity *identity.Service
	Settings *identity.Settings
	Registry *backend.Registry
	CFRules  *cloudflare.Service
	CFWorker *cloudflare.Service
	Native   *native.Backend
	Outbox   *egress.Outbox
	Jobs     *jobs.Runner
	Mail     *mail.Engine
	Alias    *alias.Service
	Backends *httpapi.BackendService
	Web      *web.Handler
	SMTP     *smtp.Server
	// SMTPAddr is the bound SMTP address (":0" resolved), nil without a
	// listener.
	SMTPAddr net.Addr
	// InstanceID is meta.instance_id, created here when veil init did not.
	InstanceID string
	// PublicHost is the host of public_url (authserv-id, Received lines).
	PublicHost string
	// Logger is the process logger every service was built with.
	Logger *slog.Logger
}

// Wire is the cli.Wire hook: it attaches every feature service to deps and
// starts the background goroutines. The returned stop function cancels them
// and waits.
func Wire(ctx context.Context, cfg config.Config, deps *httpapi.Deps) (func(), error) {
	_, stop, err := Build(ctx, cfg, deps, Options{})
	return stop, err
}

// Build is Wire with options. deps.Store, deps.Vault and deps.Logger must be
// set; everything else is filled in here.
func Build(ctx context.Context, cfg config.Config, deps *httpapi.Deps, o Options) (*Services, func(), error) {
	if deps == nil || deps.Store == nil || deps.Vault == nil {
		return nil, nil, errors.New("app: deps.Store and deps.Vault are required")
	}
	log := deps.Logger
	if log == nil {
		log = slog.Default()
		deps.Logger = log
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	st, v := deps.Store, deps.Vault

	svcs := &Services{Store: st, Vault: v, Logger: log}
	svcs.PublicHost = publicHost(cfg)
	id, err := ensureInstanceID(ctx, st)
	if err != nil {
		return nil, nil, err
	}
	svcs.InstanceID = id

	// Auth, audit, limits (section 4.5 to 4.7).
	svcs.Audit = audit.New(st, log)
	svcs.Limits = ratelimit.Default()
	svcs.Counters = ratelimit.NewPersistent(st)
	svcs.Auth = auth.New(auth.Options{
		Store:  st,
		Config: cfg,
		HMAC:   v,
		Limits: svcs.Limits,
		Audit:  svcs.Audit,
		Logger: log,
		BadPassword: func(err error) bool {
			return errors.Is(err, vault.ErrBadPassword)
		},
		Now: now,
	})
	initialized, err := v.Initialized(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("app: vault status: %w", err)
	}
	if initialized {
		svcs.Auth.SetupDone()
	}

	// Identity and settings (section 6 Identities, section 5 setting).
	svcs.Identity = identity.New(st, v, log)
	svcs.Settings = identity.NewSettings(st, v, log)

	// Backends: both Cloudflare modes and native SMTP (section 7).
	svcs.Registry = backend.NewRegistry()
	prober := o.Prober
	if prober == nil {
		prober = dns.Default()
	}
	svcs.CFRules, svcs.CFWorker, err = cloudflare.Register(svcs.Registry, cloudflare.Options{
		Store:     st,
		Vault:     v,
		Prober:    prober,
		PublicURL: cfg.PublicURL,
		BaseURL:   o.CloudflareBaseURL,
		Logger:    log,
		Now:       now,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("app: cloudflare backends: %w", err)
	}
	svcs.Native, err = native.New(native.Options{
		Store:        st,
		Prober:       prober,
		SMTPHostname: cfg.SMTPHostname,
		Logger:       log,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("app: native backend: %w", err)
	}
	svcs.Registry.Register(backend.NativeSMTP, svcs.Native)

	// Outbox and egress (section 7.5). The relay is read from the settings
	// table on every run, so changing it in the UI needs no restart.
	hostname := cfg.SMTPHostname
	if hostname == "" {
		hostname = svcs.PublicHost
	}
	outboxOpts := egress.Options{
		Store:    st,
		Crypto:   v,
		Signer:   &domainSigner{st: st, keys: v},
		Hostname: hostname,
		Logger:   log,
		Now:      now,
		Audit:    svcs.Audit.Log,
	}
	if o.RelayTLSConfig != nil {
		relayTLS := o.RelayTLSConfig
		outboxOpts.SenderFunc = func(ctx context.Context) (egress.Sender, error) {
			rc, err := egress.LoadRelayConfig(ctx, st.DB, v, hostname)
			if err != nil {
				return nil, err
			}
			rc.TLSConfig = relayTLS
			return egress.NewRelay(rc)
		}
	}
	svcs.Outbox, err = egress.New(outboxOpts)
	if err != nil {
		return nil, nil, fmt.Errorf("app: outbox: %w", err)
	}

	// Job ticker (section 3). Handlers are registered below once the
	// services they call exist.
	svcs.Jobs, err = jobs.New(jobs.Options{
		Store:        st,
		Logger:       log,
		Now:          now,
		OnAliasPurge: aliasPurgeHook(st, svcs.Registry),
		Audit:        svcs.Audit.Log,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("app: jobs: %w", err)
	}

	// Mail pipeline, inbox, reply and compose (section 7.6 to 7.8).
	svcs.Mail, err = mail.NewEngine(mail.Deps{
		Store:    st,
		Crypto:   v,
		Outbox:   svcs.Outbox,
		Settings: svcs.Settings,
		Audit:    svcs.Audit,
		Limiter:  limiterAdapter{p: svcs.Counters},
		Bounces:  bounceAdapter{o: svcs.Outbox},
		Outboxer: outboxerAdapter{o: svcs.Outbox},
		Verifier: mailauth.NewVerifier(o.LookupTXT),
		Logger:   log,
		Config: mail.Config{
			PublicHost:   svcs.PublicHost,
			SMTPHostname: cfg.SMTPHostname,
			InstanceID:   svcs.InstanceID,
		},
		Now: now,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("app: mail engine: %w", err)
	}

	// Aliases, contacts, requests.
	svcs.Alias, err = alias.NewService(alias.Deps{
		Store:    st,
		Crypto:   v,
		Backends: svcs.Registry,
		Jobs:     svcs.Jobs,
		Settings: svcs.Settings,
		Held:     svcs.Mail,
		Gen:      genAdapter{},
		Audit:    svcs.Audit,
		Logger:   log,
		Now:      now,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("app: alias service: %w", err)
	}

	// Domains and destinations (httpapi.Backends, defined by the handler
	// step next to its routes).
	svcs.Backends, err = httpapi.NewBackendService(httpapi.BackendOptions{
		Store:    st,
		Vault:    v,
		Registry: svcs.Registry,
		Rules:    svcs.CFRules,
		Worker:   svcs.CFWorker,
		Native:   svcs.Native,
		Outbox:   svcs.Outbox,
		Healthy:  svcs.Outbox.MarkDestinationHealthy,
		Limits:   svcs.Limits,
		Logger:   log,
		Now:      now,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("app: backends service: %w", err)
	}

	registerJobs(svcs)

	// Web UI (section 6 Static). Register adds an httpapi.Area, so it must
	// run before httpapi.New.
	assets := o.Assets
	if assets == nil {
		assets = Assets
	}
	if assets == nil {
		if _, serr := os.Stat(UIDir + "/" + web.IndexFile); serr == nil {
			assets = os.DirFS(UIDir)
			log.Warn("serving the web UI from disk; build with the embedded ui package for production", "dir", UIDir)
		}
	}
	if assets != nil {
		svcs.Web, err = web.Register(web.Options{Assets: assets, Logger: log})
		if err != nil {
			return nil, nil, fmt.Errorf("app: web ui: %w", err)
		}
	} else {
		log.Warn("web UI assets not available; serving the API only")
	}

	deps.Auth = httpapi.Authenticator{Service: svcs.Auth}
	deps.Audit = svcs.Audit
	deps.Identity = svcs.Identity
	deps.Settings = svcs.Settings
	deps.Alias = svcs.Alias
	deps.Mail = svcs.Mail
	deps.Backends = svcs.Backends
	deps.Jobs = svcs.Jobs

	// Background work.
	bg, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := svcs.Outbox.Run(bg); err != nil && !errors.Is(err, context.Canceled) {
			log.Error("outbox stopped", "err", err)
		}
	}()
	go func() {
		defer wg.Done()
		if err := svcs.Jobs.Run(bg); err != nil && !errors.Is(err, context.Canceled) {
			log.Error("job runner stopped", "err", err)
		}
	}()

	var smtpLn net.Listener
	if cfg.SMTPListen != "" {
		srv, ln, err := startSMTP(cfg, svcs.Mail, log, &wg)
		if err != nil {
			cancel()
			wg.Wait()
			return nil, nil, err
		}
		svcs.SMTP, smtpLn = srv, ln
		svcs.SMTPAddr = ln.Addr()
	}

	stop := func() {
		if svcs.SMTP != nil {
			sctx, c := context.WithTimeout(context.Background(), 10*time.Second)
			if err := svcs.SMTP.Shutdown(sctx); err != nil {
				log.Warn("smtp shutdown", "err", err)
			}
			c()
			// Serve may not have reached Accept yet when Shutdown ran;
			// closing the listener ourselves makes the goroutine exit.
			smtpLn.Close()
		}
		cancel()
		wg.Wait()
		v.WaitSweep()
	}
	return svcs, stop, nil
}

// publicHost is the host of public_url, else smtp_hostname, else localhost.
func publicHost(cfg config.Config) string {
	if cfg.PublicURL != "" {
		if u, err := url.Parse(cfg.PublicURL); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	if cfg.SMTPHostname != "" {
		return cfg.SMTPHostname
	}
	return "localhost"
}

// ensureInstanceID reads meta.instance_id and creates it (with created_at)
// when neither veil init nor setup wrote one yet, so the loop guard marker
// is stable from the first boot.
func ensureInstanceID(ctx context.Context, st *store.Store) (string, error) {
	var id string
	err := st.DB.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, model.MetaInstanceID).Scan(&id)
	if err == nil && id != "" {
		return id, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("app: read instance id: %w", err)
	}
	fresh := ids.New()
	err = st.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO meta (key, value) VALUES (?, ?)`, model.MetaInstanceID, fresh); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO meta (key, value) VALUES (?, ?)`, model.MetaCreatedAt, fmt.Sprint(store.Now()))
		return err
	})
	if err != nil {
		return "", fmt.Errorf("app: write instance id: %w", err)
	}
	// Another writer may have won the INSERT OR IGNORE race; read back.
	if err := st.DB.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, model.MetaInstanceID).Scan(&id); err != nil {
		return "", fmt.Errorf("app: read instance id: %w", err)
	}
	return id, nil
}
