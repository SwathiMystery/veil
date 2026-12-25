package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"time"

	"github.com/SwathiMystery/veil/internal/audit"
	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
)

// Session cookie rules of section 4.5.
const (
	CookieName      = "veil_s"
	SessionAbsolute = 7 * 24 * time.Hour
	SessionIdle     = 24 * time.Hour
	// touchEvery bounds last_seen_at and last_used_at writes to one per minute.
	touchEvery = time.Minute
)

// Session is a freshly created login: the plaintext token exists only here
// and in the cookie.
type Session struct {
	ID        string
	Token     string
	ExpiresAt int64
}

// CreateSession stores a new session for the caller of r and returns it.
// The caller sets the cookie with SessionCookie.
func (s *Service) CreateSession(ctx context.Context, r *http.Request) (*Session, error) {
	q, err := s.db()
	if err != nil {
		return nil, err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("auth: session token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	now := s.now()
	sess := &model.Session{
		ID:         ids.New(),
		TokenHash:  hashToken(token),
		CreatedAt:  now.Unix(),
		LastSeenAt: now.Unix(),
		ExpiresAt:  now.Add(SessionAbsolute).Unix(),
		IP:         s.ClientIP(r),
		UserAgent:  truncate(r.UserAgent(), 200),
	}
	if err := store.InsertSession(ctx, q, sess); err != nil {
		return nil, fmt.Errorf("auth: %w", err)
	}
	return &Session{ID: sess.ID, Token: token, ExpiresAt: sess.ExpiresAt}, nil
}

// SessionCookie builds the veil_s cookie for sess: HttpOnly, SameSite
// Strict, Path /, Secure per config.SecureCookies, expiring with the
// session's absolute lifetime.
func (s *Service) SessionCookie(sess *Session) *http.Cookie {
	exp := time.Unix(sess.ExpiresAt, 0)
	return &http.Cookie{
		Name:     CookieName,
		Value:    sess.Token,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.secure,
		SameSite: http.SameSiteStrictMode,
		Expires:  exp,
		MaxAge:   int(time.Until(exp).Seconds()),
	}
}

// ClearCookie builds the cookie that removes veil_s.
func (s *Service) ClearCookie() *http.Cookie {
	return &http.Cookie{
		Name:     CookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
	}
}

func (s *Service) authSession(r *http.Request, token string) (Principal, error) {
	q, err := s.db()
	if err != nil {
		return Principal{}, model.ErrUnauthed
	}
	ctx := r.Context()
	sess, err := store.SessionByHash(ctx, q, hashToken(token))
	if err != nil {
		if !isNoRows(err) {
			s.log.Error("session lookup", "err", err)
		}
		return Principal{}, model.ErrUnauthed
	}
	now := s.now()
	if now.Unix() >= sess.ExpiresAt || now.Sub(time.Unix(sess.LastSeenAt, 0)) > SessionIdle {
		if _, err := store.DeleteSession(ctx, q, sess.ID); err != nil {
			s.log.Error("expired session delete", "err", err)
		}
		return Principal{}, model.ErrUnauthed
	}
	if now.Sub(time.Unix(sess.LastSeenAt, 0)) >= touchEvery {
		if err := store.TouchSession(ctx, q, sess.ID, now.Unix()); err != nil {
			s.log.Error("session touch", "err", err)
		}
	}
	return Principal{Kind: KindSession, ID: sess.ID}, nil
}

// Logout deletes the session behind r's cookie, if any, and records the
// event. It is not an error to log out without a valid cookie.
func (s *Service) Logout(ctx context.Context, r *http.Request) error {
	q, err := s.db()
	if err != nil {
		return err
	}
	c, err := r.Cookie(CookieName)
	if err != nil || c.Value == "" {
		return nil
	}
	sess, err := store.SessionByHash(ctx, q, hashToken(c.Value))
	if err != nil {
		if isNoRows(err) {
			return nil
		}
		return fmt.Errorf("auth: %w", err)
	}
	if _, err := store.DeleteSession(ctx, q, sess.ID); err != nil {
		return fmt.Errorf("auth: %w", err)
	}
	s.logEvent(ctx, Principal{Kind: KindSession, ID: sess.ID}.Actor(), audit.EventLogout, "")
	return nil
}

// Sessions lists every session, most recently seen first.
func (s *Service) Sessions(ctx context.Context) ([]model.Session, error) {
	q, err := s.db()
	if err != nil {
		return nil, err
	}
	out, err := store.ListSessions(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("auth: %w", err)
	}
	return out, nil
}

// RevokeSession deletes one session; model.ErrNotFound when unknown.
func (s *Service) RevokeSession(ctx context.Context, actor, id string) error {
	q, err := s.db()
	if err != nil {
		return err
	}
	ok, err := store.DeleteSession(ctx, q, id)
	if err != nil {
		return fmt.Errorf("auth: %w", err)
	}
	if !ok {
		return model.NotFound("Session")
	}
	s.logEvent(ctx, actor, audit.EventSessionRevoked, "session "+short(id))
	return nil
}

// RevokeAllSessions deletes every session. Recovery calls it (the old
// password is presumed lost); a password change does not, since section
// 4.4 keeps every other record, including sessions, untouched.
func (s *Service) RevokeAllSessions(ctx context.Context) error {
	q, err := s.db()
	if err != nil {
		return err
	}
	if err := store.DeleteAllSessions(ctx, q); err != nil {
		return fmt.Errorf("auth: %w", err)
	}
	return nil
}

func hashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func short(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}
