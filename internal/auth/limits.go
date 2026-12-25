package auth

import (
	"context"
	"net/http"
	"strings"

	"github.com/SwathiMystery/veil/internal/audit"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/ratelimit"
)

// ErrBadPassword is the uniform 401 for a wrong master password or recovery
// key.
var ErrBadPassword = &model.Error{Status: http.StatusUnauthorized, Code: "unauthenticated", Message: "Wrong password."}

// LoginLimit admits one login or unlock attempt from r's IP: the failure
// backoff (2^n seconds after 5 wrong passwords, capped at 300), the per IP
// 10 per 15 minutes and the global 30 per 15 minutes. A refused attempt is
// not recorded anywhere; an admitted one is counted in both windows. It
// returns a 429 rate_limited with Retry-After when refused. Call it once per
// attempt, before the Argon2 work.
func (s *Service) LoginLimit(r *http.Request) error {
	ip := s.ClientIP(r)
	if wait := s.Limits.LoginBackoff.Wait(ip); wait > 0 {
		return ratelimit.Err(wait)
	}
	if ok, wait := s.Limits.LoginIP.Peek(ip); !ok {
		if wait > ratelimit.LoginDelayCap {
			wait = ratelimit.LoginDelayCap
		}
		return ratelimit.Err(wait)
	}
	if ok, wait := s.Limits.LoginGlobal.Allow(""); !ok {
		return ratelimit.Err(wait)
	}
	s.Limits.LoginIP.Allow(ip)
	return nil
}

// LoginFailed records a wrong password from r's IP for the backoff and
// writes the audit event.
func (s *Service) LoginFailed(ctx context.Context, r *http.Request, event string) {
	ip := s.ClientIP(r)
	s.Limits.LoginBackoff.Fail(ip)
	s.logEvent(ctx, audit.ActorSystem, event, "from "+ip)
}

// LoginSucceeded clears the backoff for r's IP.
func (s *Service) LoginSucceeded(r *http.Request) {
	s.Limits.LoginBackoff.Reset(s.ClientIP(r))
}

// RecoverLimit admits one recovery attempt (5 per hour process wide) or
// returns 429.
func (s *Service) RecoverLimit() error {
	if ok, wait := s.Limits.RecoverGlobal.Allow(""); !ok {
		return ratelimit.Err(wait)
	}
	return nil
}

// DefaultBadPassword is the Options.BadPassword used when none is given: it
// recognises vault.ErrBadPassword by its text ("wrong password") without
// importing the vault package.
func DefaultBadPassword(err error) bool {
	return err != nil && strings.Contains(err.Error(), "wrong password")
}

// Attempt runs one password check under the login protections: the
// unlock_from gate, LoginLimit, then verify (the vault's Unlock or
// VerifyPassword). A wrong password (Options.BadPassword, by default
// vault.ErrBadPassword) becomes ErrBadPassword and feeds the backoff; other
// verify errors (busy, not initialized) pass through unchanged. failEvent
// is the audit event for a wrong password, such as audit.EventLoginFail.
func (s *Service) Attempt(ctx context.Context, r *http.Request, failEvent string, verify func() error) error {
	if err := s.CheckUnlockFrom(r); err != nil {
		return err
	}
	if err := s.LoginLimit(r); err != nil {
		return err
	}
	if err := verify(); err != nil {
		if s.badPassword(err) {
			s.LoginFailed(ctx, r, failEvent)
			return ErrBadPassword
		}
		return err
	}
	s.LoginSucceeded(r)
	return nil
}

// Login is POST /v1/auth/login: Attempt with verify, then a new session and
// the login_ok audit event. The handler sets SessionCookie(sess) and
// returns expires_at.
func (s *Service) Login(ctx context.Context, r *http.Request, verify func() error) (*Session, error) {
	if err := s.Attempt(ctx, r, audit.EventLoginFail, verify); err != nil {
		return nil, err
	}
	sess, err := s.CreateSession(ctx, r)
	if err != nil {
		return nil, err
	}
	s.logEvent(ctx, Principal{Kind: KindSession, ID: sess.ID}.Actor(), audit.EventLoginOK, "from "+s.ClientIP(r))
	return sess, nil
}
