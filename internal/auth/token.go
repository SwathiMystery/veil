package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/SwathiMystery/veil/internal/audit"
	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/ratelimit"
	"github.com/SwathiMystery/veil/internal/store"
)

// Bearer token format of section 4.6: veil_<prefix8>_<secret43>.
const (
	TokenPrefix    = "veil_"
	TokenPrefixLen = 8
	TokenSecretLen = 43
	// MaxTokenName bounds the name column.
	MaxTokenName = 100
)

// HashToken returns sha256 of the full plaintext token, the stored form.
func HashToken(plain string) []byte { return hashToken(plain) }

// ParseToken splits a plaintext token into its prefix and reports whether
// the shape is right. It does no lookup.
func ParseToken(plain string) (prefix string, ok bool) {
	if !strings.HasPrefix(plain, TokenPrefix) {
		return "", false
	}
	rest := plain[len(TokenPrefix):]
	if len(rest) != TokenPrefixLen+1+TokenSecretLen || rest[TokenPrefixLen] != '_' {
		return "", false
	}
	prefix = rest[:TokenPrefixLen]
	secret := rest[TokenPrefixLen+1:]
	if !isBase64URL(prefix) || !isBase64URL(secret) {
		return "", false
	}
	return prefix, true
}

func isBase64URL(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return s != ""
}

// generateToken returns a fresh plaintext token and its prefix.
func generateToken() (plain, prefix string, err error) {
	raw := make([]byte, 6+32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("auth: token: %w", err)
	}
	prefix = base64.RawURLEncoding.EncodeToString(raw[:6])
	secret := base64.RawURLEncoding.EncodeToString(raw[6:])
	return TokenPrefix + prefix + "_" + secret, prefix, nil
}

// ValidScope reports whether scope is ext, cli or smtp.
func ValidScope(scope string) bool {
	switch scope {
	case model.ScopeExt, model.ScopeCLI, model.ScopeSMTP:
		return true
	}
	return false
}

// CreateToken mints a token and returns the plaintext (shown once) with the
// stored row. origin is recorded for ext tokens and ignored for the others
// (cli and smtp tokens have origin NULL). expiresIn 0 means no expiry.
// Validation failures are 422 invalid.
func (s *Service) CreateToken(ctx context.Context, actor, name, scope, origin string, expiresIn time.Duration) (string, *model.APIToken, error) {
	q, err := s.db()
	if err != nil {
		return "", nil, err
	}
	name = strings.TrimSpace(name)
	fields := map[string]string{}
	if name == "" {
		fields["name"] = "required"
	} else if len(name) > MaxTokenName {
		fields["name"] = "too long"
	}
	if !ValidScope(scope) {
		fields["scope"] = "must be ext, cli or smtp"
	}
	if expiresIn < 0 {
		fields["expires_in_seconds"] = "must be positive"
	}
	if len(fields) > 0 {
		return "", nil, model.Invalid(fields)
	}
	if scope != model.ScopeExt {
		origin = ""
	} else {
		origin = strings.ToLower(strings.TrimSpace(origin))
	}
	now := s.now()
	for attempt := 0; attempt < 3; attempt++ {
		plain, prefix, err := generateToken()
		if err != nil {
			return "", nil, err
		}
		tok := &model.APIToken{
			ID:        ids.New(),
			Name:      name,
			Prefix:    prefix,
			TokenHash: hashToken(plain),
			Scope:     scope,
			Origin:    origin,
			CreatedAt: now.Unix(),
		}
		if expiresIn > 0 {
			tok.ExpiresAt = now.Add(expiresIn).Unix()
		}
		if err := store.InsertToken(ctx, q, tok); err != nil {
			if store.IsUnique(err) {
				continue
			}
			return "", nil, fmt.Errorf("auth: %w", err)
		}
		s.logEvent(ctx, actor, audit.EventTokenCreated, fmt.Sprintf("%s token %s (%s)", scope, prefix, name))
		return plain, tok, nil
	}
	return "", nil, fmt.Errorf("auth: token prefix collision")
}

// Tokens lists the tokens that are not revoked, newest first.
func (s *Service) Tokens(ctx context.Context) ([]model.APIToken, error) {
	q, err := s.db()
	if err != nil {
		return nil, err
	}
	out, err := store.ListTokens(ctx, q, false)
	if err != nil {
		return nil, fmt.Errorf("auth: %w", err)
	}
	return out, nil
}

// RevokeToken sets revoked_at; model.ErrNotFound when the id is unknown or
// already revoked.
func (s *Service) RevokeToken(ctx context.Context, actor, id string) error {
	q, err := s.db()
	if err != nil {
		return err
	}
	ok, err := store.RevokeToken(ctx, q, id, s.now().Unix())
	if err != nil {
		return fmt.Errorf("auth: %w", err)
	}
	if !ok {
		return model.NotFound("Token")
	}
	s.logEvent(ctx, actor, audit.EventTokenRevoked, "token "+short(id))
	return nil
}

// VerifyToken checks a plaintext token against the store without the HTTP
// origin rules: shape, prefix lookup, constant time hash compare, revoked
// and expired. It returns model.ErrUnauthed on any failure. SMTP submission
// uses it for AUTH and then checks Scope itself.
func (s *Service) VerifyToken(ctx context.Context, plain string) (*model.APIToken, error) {
	q, err := s.db()
	if err != nil {
		return nil, model.ErrUnauthed
	}
	prefix, ok := ParseToken(strings.TrimSpace(plain))
	if !ok {
		return nil, model.ErrUnauthed
	}
	tok, err := store.TokenByPrefix(ctx, q, prefix)
	if err != nil {
		if !isNoRows(err) {
			s.log.Error("token lookup", "err", err)
		}
		return nil, model.ErrUnauthed
	}
	if subtle.ConstantTimeCompare(tok.TokenHash, hashToken(strings.TrimSpace(plain))) != 1 {
		return nil, model.ErrUnauthed
	}
	now := s.now().Unix()
	if tok.RevokedAt != 0 || (tok.ExpiresAt != 0 && now >= tok.ExpiresAt) {
		return nil, model.ErrUnauthed
	}
	return tok, nil
}

// authBearer authenticates an Authorization header: 20 failures per minute
// per IP yield 429, otherwise 401 on any mismatch and 403 origin when the
// bound origin does not match (or a cli token arrives with any Origin).
func (s *Service) authBearer(r *http.Request, header string) (Principal, error) {
	ip := s.ClientIP(r)
	if ok, wait := s.Limits.BearerFailIP.Peek(ip); !ok {
		return Principal{}, ratelimit.Err(wait)
	}
	fail := func(err error) (Principal, error) {
		s.Limits.BearerFailIP.Allow(ip)
		return Principal{}, err
	}
	scheme, plain, found := strings.Cut(strings.TrimSpace(header), " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return fail(model.ErrUnauthed)
	}
	tok, err := s.VerifyToken(r.Context(), plain)
	if err != nil {
		return fail(err)
	}
	if tok.Scope != model.ScopeExt && tok.Scope != model.ScopeCLI {
		return fail(model.ErrUnauthed)
	}
	origin := strings.ToLower(strings.TrimSpace(r.Header.Get("Origin")))
	if tok.Origin != "" {
		if origin != tok.Origin {
			s.logEvent(r.Context(), "token:"+tok.Prefix, audit.EventTokenDenied, "origin mismatch")
			return fail(model.ErrOrigin)
		}
	} else if origin != "" {
		s.logEvent(r.Context(), "token:"+tok.Prefix, audit.EventTokenDenied, "unexpected origin on cli token")
		return fail(model.ErrOrigin)
	}
	now := s.now()
	if now.Sub(time.Unix(tok.LastUsedAt, 0)) >= touchEvery {
		if q, err := s.db(); err == nil {
			if err := store.TouchToken(r.Context(), q, tok.ID, now.Unix()); err != nil {
				s.log.Error("token touch", "err", err)
			}
		}
	}
	return Principal{Kind: KindToken, ID: tok.ID, Prefix: tok.Prefix, Scope: tok.Scope, Origin: tok.Origin}, nil
}
