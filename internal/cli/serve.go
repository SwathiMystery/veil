package cli

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"github.com/SwathiMystery/veil/internal/config"
	"github.com/SwathiMystery/veil/internal/httpapi"
	"github.com/SwathiMystery/veil/internal/store"
	"github.com/SwathiMystery/veil/internal/vault"
	"github.com/SwathiMystery/veil/internal/version"
)

// Wire lets the integration step attach the feature services (auth,
// identity, alias, mail, backends, jobs, settings, audit), the SMTP
// listener and the job ticker to the server without editing this package.
// It runs after the store and vault exist and before httpapi.New. The
// returned stop function runs at shutdown. When nil, serve boots with the
// store and vault only, which is enough for /v1/health, setup and every
// handler that needs nothing more.
var Wire func(ctx context.Context, cfg config.Config, deps *httpapi.Deps) (stop func(), err error)

// Serve runs the server until ctx is cancelled or a termination signal
// arrives. It is exported so an integration test can boot the real thing.
func Serve(ctx context.Context, cfg config.Config, getenv func(string) string, stderr io.Writer) error {
	a := newApp(os.Stdin, os.Stdout, stderr, getenv)
	return a.serve(ctx, cfg)
}

// cmdServe parses the serve flags through internal/config (flags > env >
// file > defaults) and runs the server.
func (a *app) cmdServe(ctx context.Context, args []string) (int, error) {
	for _, arg := range args {
		if arg == "-h" || arg == "--help" || arg == "-help" {
			cfg := config.Defaults()
			fs := config.FlagSet("serve", &cfg)
			fs.SetOutput(a.stderr)
			fmt.Fprintln(a.stderr, "Usage: veil serve [flags]")
			fs.PrintDefaults()
			return ExitOK, nil
		}
	}
	cfg, err := config.Load(args, a.getenv)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK, nil
		}
		if errors.Is(err, config.ErrInvalid) {
			return ExitUsage, usagef("serve: %v", err)
		}
		return ExitError, err
	}
	if a.dataDir != "" {
		cfg.DataDir = a.dataDir
		if cfg.ServiceKeyFile == "" || strings.HasSuffix(cfg.ServiceKeyFile, ServiceKey) {
			cfg.ServiceKeyFile = filepath.Join(cfg.DataDir, ServiceKey)
		}
	}
	if err := a.serve(ctx, cfg); err != nil {
		return ExitError, err
	}
	return ExitOK, nil
}

func (a *app) serve(ctx context.Context, cfg config.Config) error {
	logger := newLogger(a.stderr, cfg.LogLevel)
	limitCoreDumps(logger)
	for _, w := range cfg.Warnings() {
		logger.Warn("configuration: " + w)
	}

	st, err := store.OpenDir(ctx, cfg.DataDir)
	if err != nil {
		return err
	}
	defer st.Close()

	skPath := cfg.ServiceKeyFile
	if skPath == "" {
		skPath = filepath.Join(cfg.DataDir, ServiceKey)
	}
	sk, err := a.loadServiceKey(skPath)
	if err != nil {
		return err
	}
	defer zero(sk)

	_, devErr := os.Stat(filepath.Join(cfg.DataDir, DeviceKey))
	hasDeviceKey := devErr == nil
	idle, err := idleLockSetting(ctx, st, hasDeviceKey)
	if err != nil {
		return err
	}
	v, err := vault.New(vault.Options{
		Store:      st,
		DataDir:    cfg.DataDir,
		ServiceKey: sk,
		IdleLock:   idle,
		Logger:     logger,
	})
	if err != nil {
		return err
	}
	defer v.Lock()

	initialized, err := v.Initialized(ctx)
	if err != nil {
		return err
	}
	if initialized && hasDeviceKey {
		if err := v.UnlockWithDevice(ctx); err != nil {
			logger.Warn("device key unlock failed, starting locked", "err", err)
		}
	}
	if !initialized {
		if cfg.SetupToken == "" {
			cfg.SetupToken = newSetupToken()
		}
		fmt.Fprintf(a.stderr, "No vault yet. Open the web UI to finish setup. From another machine the setup page needs this token:\n  %s\n", cfg.SetupToken)
	}

	deps := httpapi.Deps{Store: st, Vault: v, Logger: logger}
	stop := func() {}
	if Wire != nil {
		s, err := Wire(ctx, cfg, &deps)
		if err != nil {
			return fmt.Errorf("wire services: %w", err)
		}
		if s != nil {
			stop = s
		}
	}
	defer stop()

	handler := httpapi.New(cfg, deps)
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       5 * time.Minute,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    1 << 20,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}

	scheme := "http"
	var listenFn func() error
	switch {
	case cfg.TLSCert != "" && cfg.TLSKey != "":
		scheme = "https"
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		listenFn = func() error { return srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey) }
	case cfg.ACMEHost != "":
		scheme = "https"
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(cfg.ACMEHost),
			Cache:      autocert.DirCache(filepath.Join(cfg.DataDir, "acme")),
		}
		srv.TLSConfig = m.TLSConfig()
		srv.TLSConfig.MinVersion = tls.VersionTLS12
		listenFn = func() error { return srv.ListenAndServeTLS("", "") }
	default:
		listenFn = srv.ListenAndServe
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	sigs := make(chan os.Signal, 2)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)

	errc := make(chan error, 1)
	go func() {
		logger.Info("veil listening", "url", scheme+"://"+displayAddr(cfg.Listen), "data", cfg.DataDir, "version", version.String())
		errc <- listenFn()
	}()

	for {
		select {
		case err := <-errc:
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				return fmt.Errorf("listen %s: %w", cfg.Listen, err)
			}
			return nil
		case sig := <-sigs:
			if sig == syscall.SIGHUP {
				logger.Info("SIGHUP: locking the vault")
				v.Lock()
				continue
			}
			logger.Info("shutting down", "signal", sig.String())
			v.Lock()
			shutdownCtx, c2 := context.WithTimeout(context.Background(), 10*time.Second)
			err := srv.Shutdown(shutdownCtx)
			c2()
			if err != nil {
				return fmt.Errorf("shutdown: %w", err)
			}
			<-errc
			return nil
		case <-ctx.Done():
			v.Lock()
			shutdownCtx, c2 := context.WithTimeout(context.Background(), 10*time.Second)
			err := srv.Shutdown(shutdownCtx)
			c2()
			<-errc
			return err
		}
	}
}

// idleLockSetting reads idle_lock_seconds, defaulting to never when a device
// key exists and 12 hours otherwise (section 4.3).
func idleLockSetting(ctx context.Context, st *store.Store, deviceKey bool) (time.Duration, error) {
	var val string
	err := st.DB.QueryRowContext(ctx, "SELECT value FROM setting WHERE key = 'idle_lock_seconds'").Scan(&val)
	if err != nil {
		if store.IsNoRows(err) {
			if deviceKey {
				return 0, nil
			}
			return vault.DefaultIdleLock, nil
		}
		return 0, fmt.Errorf("read idle_lock_seconds: %w", err)
	}
	var secs int64
	if _, err := fmt.Sscanf(strings.TrimSpace(val), "%d", &secs); err != nil || secs < 0 {
		return vault.DefaultIdleLock, nil
	}
	return time.Duration(secs) * time.Second, nil
}

// newSetupToken returns 32 base64url characters.
func newSetupToken() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func newLogger(w io.Writer, level string) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn", "warning":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	if w == nil {
		w = os.Stderr
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: lvl}))
}

// displayAddr turns ":8787" into "localhost:8787" for the startup line.
func displayAddr(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return listen
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "localhost"
	}
	return net.JoinHostPort(host, port)
}
