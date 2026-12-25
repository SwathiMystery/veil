package httpapi

import (
	"context"

	"github.com/SwathiMystery/veil/internal/model"
)

// Access is the auth legend of docs/SPEC.md section 6 for one route: which
// credentials may call it and whether the vault must be unlocked. Combine
// with |. P (zero) is public.
type Access uint8

// Access flags. The single letters match the legend in the route tables.
const (
	S Access = 1 << iota // session cookie (CSRF checked on mutations)
	E                    // bearer token with scope ext
	C                    // bearer token with scope cli
	U                    // vault must be unlocked, else 423 vault_locked
)

// P is public: no credential, the route states its own protection.
const P Access = 0

// Long names for readers who prefer them.
const (
	AccessSession  = S
	AccessExt      = E
	AccessCLI      = C
	AccessUnlocked = U
	AccessPublic   = P
)

// Principal is the authenticated caller.
type Principal struct {
	Kind   string // "session" or "token"
	ID     string // session id or api_token id
	Prefix string // api_token prefix, for the audit actor
	Scope  string // "" for sessions; ext, cli or smtp for tokens
	Origin string // bound Origin of an ext token
}

// Principal kinds.
const (
	KindSession = "session"
	KindToken   = "token"
)

// Actor renders the audit_log actor: "session:<id8>" or "token:<prefix>".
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
	return "system"
}

// Satisfies reports whether this principal may call a route with access a.
// The U bit is about the vault, not the caller, and is ignored here.
func (p Principal) Satisfies(a Access) bool {
	switch p.Kind {
	case KindSession:
		return a&S != 0
	case KindToken:
		switch p.Scope {
		case model.ScopeExt:
			return a&E != 0
		case model.ScopeCLI:
			return a&C != 0
		}
	}
	return false
}

type principalKey struct{}

// WithPrincipal stores the caller in the context; Guard does this.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// PrincipalFrom returns the caller stored by Guard, if any.
func PrincipalFrom(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok
}

// ActorFrom returns the audit actor for the request, "system" when the
// route is public.
func ActorFrom(ctx context.Context) string {
	if p, ok := PrincipalFrom(ctx); ok {
		return p.Actor()
	}
	return "system"
}
