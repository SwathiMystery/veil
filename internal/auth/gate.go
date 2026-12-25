package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/SwathiMystery/veil/internal/audit"
	"github.com/SwathiMystery/veil/internal/config"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/ratelimit"
)

// SetupTokenLen is the length of a generated setup token (24 random bytes
// in base64url).
const SetupTokenLen = 32

// ErrSetupDenied is the 403 for POST /v1/setup from a non loopback address
// without the right setup token.
var ErrSetupDenied = &model.Error{Status: http.StatusForbidden, Code: "forbidden", Message: "Setup is accepted from localhost or with the setup token printed by veil serve."}

// CheckUnlockFrom applies the unlock_from CIDR gate (section 4.5): when the
// list is set and the client IP is outside every network, model.ErrForbidden.
func (s *Service) CheckUnlockFrom(r *http.Request) error {
	return checkNets(r, s.nets, s.cfg)
}

// CheckUnlockFrom is the standalone form of Service.CheckUnlockFrom.
func CheckUnlockFrom(r *http.Request, cfg config.Config) error {
	return checkNets(r, cfg.UnlockNets(), cfg)
}

// checkNets matches the client address against nets. A loopback peer that
// is really a reverse proxy (IsLoopbackClient false) has an unknown client
// address and is refused rather than matched against 127.0.0.1.
func checkNets(r *http.Request, nets []*net.IPNet, cfg config.Config) error {
	if len(nets) == 0 {
		return nil
	}
	ip := net.ParseIP(ClientIP(r, cfg.TrustProxy))
	if ip == nil {
		return model.ErrForbidden
	}
	if ip.IsLoopback() && !IsLoopbackClient(r, cfg) {
		return model.ErrForbidden
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return nil
		}
	}
	return model.ErrForbidden
}

// Gated paths: unlock_from applies to these POST routes.
var unlockFromPaths = map[string]bool{
	"/v1/auth/login":    true,
	"/v1/vault/unlock":  true,
	"/v1/vault/recover": true,
	"/v1/setup":         true,
}

// UnlockFromApplies reports whether the unlock_from gate covers this
// request (POST to login, unlock, recover or setup).
func UnlockFromApplies(r *http.Request) bool {
	return r.Method == http.MethodPost && unlockFromPaths[r.URL.Path]
}

// setupGate holds the one time setup token (section 4.5, A14).
type setupGate struct {
	mu       sync.Mutex
	token    string
	attempts int
	done     bool
	log      *slog.Logger
}

func newSetupGate(configured string, log *slog.Logger) *setupGate {
	g := &setupGate{log: log}
	if configured != "" {
		g.token = configured
	} else {
		g.token = newSetupToken()
	}
	return g
}

func newSetupToken() string {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		panic("auth: crypto/rand failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

// SetupToken returns the current setup token so veil serve can print it, or
// "" once setup has completed.
func (s *Service) SetupToken() string {
	s.setup.mu.Lock()
	defer s.setup.mu.Unlock()
	if s.setup.done {
		return ""
	}
	return s.setup.token
}

// SetupNeedsToken reports whether a POST /v1/setup from r's address would
// need the token (true for every non loopback client). GET /v1/setup puts
// it in needs_token.
func (s *Service) SetupNeedsToken(r *http.Request) bool {
	return !IsLoopbackClient(r, s.cfg)
}

// CheckSetup enforces the setup gate for one POST /v1/setup: loopback
// clients pass; others must present the token. A wrong token counts as an
// attempt; after 10 failed attempts the token is regenerated and logged.
// Once SetupDone has been called every caller is refused here with 409
// (the vault exists). The httpapi middleware calls this before the handler.
func (s *Service) CheckSetup(ctx context.Context, r *http.Request, bodyToken string) error {
	g := s.setup
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.done {
		return model.Conflict("already_initialized", "Setup has already been completed.")
	}
	if IsLoopbackClient(r, s.cfg) {
		return nil
	}
	bodyToken = strings.TrimSpace(bodyToken)
	if bodyToken != "" && subtle.ConstantTimeCompare([]byte(bodyToken), []byte(g.token)) == 1 {
		return nil
	}
	g.attempts++
	ip := s.ClientIP(r)
	s.logEvent(ctx, audit.ActorSystem, audit.EventSetupDenied, "setup token refused from "+ip)
	if g.attempts >= ratelimit.SetupAttempts {
		g.attempts = 0
		g.token = newSetupToken()
		g.log.Warn("setup token regenerated after repeated failures", "setup_token", g.token)
	}
	return ErrSetupDenied
}

// SetupDone forgets the setup token; call it when the vault row exists
// (after a successful POST /v1/setup, and at boot when already initialized).
func (s *Service) SetupDone() {
	s.setup.mu.Lock()
	defer s.setup.mu.Unlock()
	s.setup.done = true
	s.setup.token = ""
}

// SetupCompleted reports whether SetupDone has been called.
func (s *Service) SetupCompleted() bool {
	s.setup.mu.Lock()
	defer s.setup.mu.Unlock()
	return s.setup.done
}
