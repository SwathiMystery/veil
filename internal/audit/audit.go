// Package audit writes and reads the audit_log table of docs/SPEC.md
// section 5. Log never fails the caller: a database error is logged through
// slog and swallowed. Detail strings must not carry secrets; every email
// address found in detail is replaced by Hash form (first 6 hex characters
// of sha256 of the lowercased address plus "@" and the domain) before the
// row is written, so a leaked audit log reveals correlation, not addresses.
//
// Actor strings follow section 5: "session:<id8>", "token:<prefix>",
// "system", "smtp:<ip>", "cf", "cli". httpapi.ActorFrom(ctx) renders the
// first two for request handlers.
package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
)

// Event names used by the auth step. Other steps add their own; keep them
// snake_case.
const (
	EventSetupOK        = "setup_ok"
	EventSetupDenied    = "setup_denied"
	EventLoginOK        = "login_ok"
	EventLoginFail      = "login_fail"
	EventLogout         = "logout"
	EventUnlock         = "unlock"
	EventLock           = "lock"
	EventRecover        = "recover"
	EventPasswordChange = "password_change"
	EventPairingCreated = "pairing_created"
	EventPairOK         = "pair_ok"
	EventPairFail       = "pair_fail"
	EventTokenCreated   = "token_created"
	EventTokenRevoked   = "token_revoked"
	EventTokenDenied    = "token_denied"
	EventSessionRevoked = "session_revoked"
	EventCSRF           = "csrf_refused"
	EventRateLimited    = "rate_limited"
)

// Actors without a principal.
const (
	ActorSystem = "system"
	ActorCF     = "cf"
	ActorCLI    = "cli"
)

// SMTPActor renders "smtp:<ip>".
func SMTPActor(ip string) string { return "smtp:" + ip }

// Logger is the audit log on one store.
type Logger struct {
	st  *store.Store
	log *slog.Logger
	now func() time.Time
}

// New returns a Logger. st may be nil, in which case events are only written
// to the slog logger (useful in tests and in the CLI).
func New(st *store.Store, log *slog.Logger) *Logger {
	if log == nil {
		log = slog.Default()
	}
	return &Logger{st: st, log: log, now: time.Now}
}

// SetClock replaces the clock, for tests.
func (l *Logger) SetClock(now func() time.Time) { l.now = now }

// writeTimeout bounds the insert so a stuck database cannot hang a request
// that is already finishing.
const writeTimeout = 5 * time.Second

// Log records event by actor with detail. Addresses in detail are hashed.
// The write uses a context detached from the request's cancellation so an
// aborted request still leaves its trace.
func (l *Logger) Log(ctx context.Context, actor, event, detail string) {
	if actor == "" {
		actor = ActorSystem
	}
	detail = Redact(detail)
	if l.st == nil {
		l.log.Info("audit", "actor", actor, "event", event, "detail", detail)
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writeTimeout)
	defer cancel()
	if _, err := store.InsertAudit(wctx, l.st.DB, l.now().Unix(), actor, event, detail); err != nil {
		l.log.Error("audit write failed", "err", err, "actor", actor, "event", event)
	}
	l.log.Debug("audit", "actor", actor, "event", event, "detail", detail)
}

// List returns up to limit entries with id below before (0 for the newest),
// newest first, for GET /v1/audit.
func (l *Logger) List(ctx context.Context, limit int, before int64) ([]model.AuditEntry, error) {
	if l.st == nil {
		return nil, nil
	}
	return store.ListAudit(ctx, l.st.DB, limit, before)
}

// Prune removes entries older than keep.
func (l *Logger) Prune(ctx context.Context, keep time.Duration) (int64, error) {
	if l.st == nil {
		return 0, nil
	}
	return store.PruneAudit(ctx, l.st.DB, l.now().Add(-keep).Unix())
}

// Hash renders an email address as the first 6 hex characters of
// sha256(lowercased address) followed by "@" and the lowercased domain:
// "a1b2c3@example.com". Input without "@" is hashed whole with no domain.
func Hash(address string) string {
	addr := strings.ToLower(strings.TrimSpace(address))
	sum := sha256.Sum256([]byte(addr))
	short := hex.EncodeToString(sum[:3])
	if at := strings.LastIndexByte(addr, '@'); at >= 0 && at < len(addr)-1 {
		return short + "@" + addr[at+1:]
	}
	return short
}

// addressRe matches address like tokens: a local part, "@", and a domain
// with at least one dot. Angle brackets and surrounding punctuation are left
// in place.
var addressRe = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)

// Redact replaces every email address in s with its Hash form.
func Redact(s string) string {
	if !strings.Contains(s, "@") {
		return s
	}
	return addressRe.ReplaceAllStringFunc(s, Hash)
}
