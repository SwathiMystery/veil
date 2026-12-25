// Package auth implements docs/SPEC.md sections 4.5 and 4.6: web sessions,
// bearer tokens for the extension, the CLI and SMTP submission, pairing
// codes, the CSRF triple check, the security headers, the setup gate and the
// unlock_from CIDR gate, plus the login rate limit glue over ratelimit.
//
// One Service per process:
//
//	svc := auth.New(auth.Options{Store: st, Config: cfg, HMAC: vlt, Audit: aud, Logger: log})
//	deps.Auth = httpapi.Authenticator{Service: svc}
//
// Handlers reach it again with httpapi.AuthService(d). What they call:
//
//   - Login flow (POST /v1/auth/login): svc.Login(ctx, r, verify) runs the
//     unlock_from gate, the login rate limits and backoff, the caller's
//     verify func (vault Unlock or VerifyPassword), the audit events, and
//     returns a Session whose cookie is svc.SessionCookie(sess). Logout is
//     svc.Logout(ctx, r) plus svc.ClearCookie().
//   - Unlock and recover (POST /v1/vault/unlock, /v1/vault/recover):
//     svc.Attempt(ctx, r, event, verify) applies the same limits without a
//     session; svc.RecoverLimit() and svc.CheckUnlockFrom(r) are the parts.
//   - Tokens (GET, POST, DELETE /v1/tokens): svc.Tokens, svc.CreateToken,
//     svc.RevokeToken. The plaintext is returned once by CreateToken.
//   - Pairing (POST /v1/pairing, POST /v1/pair): svc.CreatePairing and
//     svc.Pair. Pair applies the 10 per hour per IP limit and burns a code
//     after 5 wrong attempts.
//   - Setup (GET and POST /v1/setup): the httpapi middleware chain enforces
//     the loopback or setup_token rule before the handler runs; handlers
//     call svc.SetupNeedsToken(r) for the GET body and svc.SetupDone() when
//     the vault row exists.
//   - SMTP submission (R2): svc.VerifyToken(ctx, plain) checks a token
//     without the HTTP origin rules and returns the row for a scope check.
//   - Jobs: svc.Sweep(ctx) expires sessions and pairing codes.
//
// Authentication of a request is Authenticate(r): a bearer token when an
// Authorization header is present, otherwise the veil_s cookie. Bearer
// requests are origin bound and skip CSRF; cookie requests are CSRF checked
// by the httpapi Guard through CheckCSRF.
//
// Everything user facing is a *model.Error so httpapi.WriteError renders it.
package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/SwathiMystery/veil/internal/audit"
	"github.com/SwathiMystery/veil/internal/config"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/ratelimit"
	"github.com/SwathiMystery/veil/internal/store"
)

// Principal is the authenticated caller. httpapi converts it to its own
// Principal with the same fields.
type Principal struct {
	Kind   string // KindSession or KindToken
	ID     string // session id or api_token id
	Prefix string // api_token prefix
	Scope  string // "" for sessions; ext, cli for tokens
	Origin string // bound Origin of an ext token
}

// Principal kinds.
const (
	KindSession = "session"
	KindToken   = "token"
)

// Actor renders the audit actor: "session:<id8>" or "token:<prefix>".
func (p Principal) Actor() string {
	switch p.Kind {
	case KindSession:
		id := p.ID
		if len(id) > 8 {
			id = id[:8]
		}
		return "session:" + id
	case KindToken:
		return "token:" + p.Prefix
	}
	return audit.ActorSystem
}

// Keyed computes HMAC-SHA256(SK, data); *vault.Vault satisfies it.
type Keyed interface {
	HMAC(data []byte) []byte
}

// Auditor records events; *audit.Logger satisfies it.
type Auditor interface {
	Log(ctx context.Context, actor, event, detail string)
}

// Options configure New. Store and Config are required; HMAC is required
// for pairing codes; Limits defaults to ratelimit.Default(); Audit may be
// nil (events are then only logged through Logger).
type Options struct {
	Store  *store.Store
	Config config.Config
	HMAC   Keyed
	Limits *ratelimit.Limits
	Audit  Auditor
	Logger *slog.Logger
	// BadPassword tells a wrong password apart from other verify errors in
	// Attempt and Login; nil means DefaultBadPassword. Wire it as
	// func(err error) bool { return errors.Is(err, vault.ErrBadPassword) }.
	BadPassword func(error) bool
	// Now replaces the clock, for tests.
	Now func() time.Time
}

// Service holds the auth state. Limits is exported so other packages can
// share the same limiters (SMTP ingress, destination codes).
type Service struct {
	st     *store.Store
	cfg    config.Config
	hmac   Keyed
	Limits *ratelimit.Limits
	audit  Auditor
	log    *slog.Logger
	now    func() time.Time
	nets   []*net.IPNet
	setup  *setupGate
	secure bool

	badPassword func(error) bool
}

// New builds the service. It never fails for a usable Options; a nil Store
// is tolerated so tests of the pure helpers can run, but every database
// method then returns an error.
func New(o Options) *Service {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Limits == nil {
		o.Limits = ratelimit.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.BadPassword == nil {
		o.BadPassword = DefaultBadPassword
	}
	s := &Service{
		st:     o.Store,
		cfg:    o.Config,
		hmac:   o.HMAC,
		Limits: o.Limits,
		audit:  o.Audit,
		log:    o.Logger,
		now:    o.Now,
		nets:   o.Config.UnlockNets(),
		secure: o.Config.SecureCookies(),

		badPassword: o.BadPassword,
	}
	s.setup = newSetupGate(o.Config.SetupToken, o.Logger)
	// insecure without trust_proxy is reported once at startup from
	// config.Warnings (veil serve) and by the doctor; IsLoopbackClient and
	// CheckUnlockFrom apply the rule here.
	return s
}

// Config returns the configuration the service was built with.
func (s *Service) Config() config.Config { return s.cfg }

func (s *Service) db() (store.Querier, error) {
	if s.st == nil {
		return nil, errors.New("auth: no store")
	}
	return s.st.DB, nil
}

func (s *Service) logEvent(ctx context.Context, actor, event, detail string) {
	if s.audit != nil {
		s.audit.Log(ctx, actor, event, detail)
		return
	}
	s.log.Info("audit", "actor", actor, "event", event, "detail", audit.Redact(detail))
}

// Authenticate identifies the caller: a bearer token when the Authorization
// header is present, else the session cookie. Errors are model.ErrUnauthed
// (401), model.ErrOrigin (403 origin) or a 429 rate_limited for too many
// failed bearer attempts from the IP.
func (s *Service) Authenticate(r *http.Request) (Principal, error) {
	if ah := r.Header.Get("Authorization"); ah != "" {
		return s.authBearer(r, ah)
	}
	if c, err := r.Cookie(CookieName); err == nil && c.Value != "" {
		return s.authSession(r, c.Value)
	}
	return Principal{}, model.ErrUnauthed
}

// ClientIP returns the client address of r as a bare IP string: the last
// X-Forwarded-For entry (or X-Real-IP) when trust_proxy is set, otherwise
// the connection's remote address.
func (s *Service) ClientIP(r *http.Request) string {
	return ClientIP(r, s.cfg.TrustProxy)
}

// ClientIP is the standalone form of Service.ClientIP.
func ClientIP(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			if ip := cleanIP(parts[len(parts)-1]); ip != "" {
				return ip
			}
		}
		if ip := cleanIP(r.Header.Get("X-Real-IP")); ip != "" {
			return ip
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := cleanIP(host); ip != "" {
		return ip
	}
	return strings.TrimSpace(host)
}

func cleanIP(s string) string {
	s = strings.Trim(strings.TrimSpace(s), "[]")
	if ip := net.ParseIP(s); ip != nil {
		return ip.String()
	}
	return ""
}

// IsLoopbackRequest reports whether r comes from a loopback client (127/8
// or ::1) that may use the loopback privileges (setup without the token).
// With trustProxy the forwarded client address decides, as in ClientIP.
// Without it the connection peer must be loopback and the request must
// carry no forwarding header: a loopback peer that sends X-Forwarded-For,
// X-Real-IP or Forwarded is a reverse proxy whose real client is unknown,
// so it is not loopback. Prefer IsLoopbackClient when the config is at
// hand; it also covers a proxy that adds no headers.
func IsLoopbackRequest(r *http.Request, trustProxy bool) bool {
	if !trustProxy && hasForwardedHeaders(r) {
		return false
	}
	ip := net.ParseIP(ClientIP(r, trustProxy))
	return ip != nil && ip.IsLoopback()
}

// IsLoopbackClient is IsLoopbackRequest with the full config: when insecure
// is set without trust_proxy the listener is by definition behind a reverse
// proxy on the same host (the only supported use of insecure), so every
// peer is the proxy and nobody is loopback.
func IsLoopbackClient(r *http.Request, cfg config.Config) bool {
	if cfg.Insecure && !cfg.TrustProxy {
		return false
	}
	return IsLoopbackRequest(r, cfg.TrustProxy)
}

// hasForwardedHeaders reports whether a reverse proxy marked the request.
func hasForwardedHeaders(r *http.Request) bool {
	return r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-Real-IP") != "" || r.Header.Get("Forwarded") != ""
}

// Sweep deletes expired and idle sessions and dead pairing codes. The jobs
// ticker calls it every few minutes.
func (s *Service) Sweep(ctx context.Context) error {
	q, err := s.db()
	if err != nil {
		return err
	}
	now := s.now()
	if _, err := store.DeleteExpiredSessions(ctx, q, now.Unix(), now.Add(-SessionIdle).Unix()); err != nil {
		return fmt.Errorf("auth: sweep: %w", err)
	}
	if _, err := store.DeleteDeadPairingCodes(ctx, q, now.Unix(), ratelimit.PairCodeAttempts); err != nil {
		return fmt.Errorf("auth: sweep: %w", err)
	}
	return nil
}

func isNoRows(err error) bool {
	return errors.Is(err, sql.ErrNoRows)
}
