package httpapi

// Middleware of docs/SPEC.md sections 4.5 to 4.8 (auth step). This file
// defines Chain, Guard and SecurityHeaders (the names server.go relies on)
// plus the adapters and helpers handler files use:
//
//   - Authenticator{Service: svc} satisfies the Auth interface of deps.go
//     with an *auth.Service; AuthService(d) gets the service back from Deps.
//   - Guard(d, a) enforces the access legend of one route: Authenticate,
//     scope check (403 scope for tokens, 403 forbidden otherwise), the CSRF
//     triple check on cookie authenticated mutations (403 csrf), and 423
//     vault_locked for U routes. Handle in server.go applies it to every
//     registered route, so handler files rarely call it directly.
//   - RequireSession(d), RequireScope(d, scope), RequireUnlocked(d) and
//     Public are the same thing spelled as single purpose wrappers for
//     handlers mounted outside Handle (static files, /view routes).
//   - Chain(cfg, d) is the global stack around the mux: Recover, security
//     headers, the gates (unlock_from on login, unlock, recover and setup;
//     the loopback or setup_token rule on POST /v1/setup) and the request
//     log.
//
// Gated routes never reach their handler when the gate refuses, so the
// setup, login, unlock and recover handlers do not repeat those checks.

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"

	"github.com/SwathiMystery/veil/internal/auth"
	"github.com/SwathiMystery/veil/internal/config"
	"github.com/SwathiMystery/veil/internal/model"
)

// Authenticator adapts *auth.Service to the Auth interface.
type Authenticator struct {
	Service *auth.Service
}

// Authenticate implements Auth.
func (a Authenticator) Authenticate(r *http.Request) (Principal, error) {
	if a.Service == nil {
		return Principal{}, model.ErrUnauthed
	}
	p, err := a.Service.Authenticate(r)
	if err != nil {
		return Principal{}, err
	}
	return Principal{Kind: p.Kind, ID: p.ID, Prefix: p.Prefix, Scope: p.Scope, Origin: p.Origin}, nil
}

// CheckCSRF implements csrfChecker with the service's configuration.
func (a Authenticator) CheckCSRF(r *http.Request) error {
	if a.Service == nil {
		return auth.CheckCSRF(r, config.Config{})
	}
	return a.Service.CheckCSRF(r)
}

// csrfChecker is what Guard asks of d.Auth for cookie authenticated
// mutations. Authenticator implements it; a test double may too.
type csrfChecker interface {
	CheckCSRF(r *http.Request) error
}

// AuthService returns the *auth.Service behind d.Auth, or nil when d.Auth
// is not an Authenticator.
func AuthService(d Deps) *auth.Service {
	if a, ok := d.Auth.(Authenticator); ok {
		return a.Service
	}
	if a, ok := d.Auth.(*Authenticator); ok && a != nil {
		return a.Service
	}
	return nil
}

// Chain returns the global middleware applied around the mux, outermost
// first.
func Chain(cfg config.Config, d Deps) []Middleware {
	return []Middleware{
		Recover(d.Logger),
		SecurityHeaders(cfg),
		Gates(cfg, d),
		RequestLog(d.Logger),
	}
}

// SecurityHeaders sets the response headers of section 4.5 on every
// response, HSTS included when TLS terminates here. /view routes override
// Content-Security-Policy themselves.
func SecurityHeaders(cfg config.Config) Middleware {
	hsts := cfg.HasTLS()
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			auth.SetSecurityHeaders(w.Header(), hsts)
			next.ServeHTTP(w, r)
		})
	}
}

// maxGateBody bounds the body the setup gate reads to find setup_token.
const maxGateBody = 64 << 10

// Gates enforces unlock_from on POST /v1/auth/login, /v1/vault/unlock,
// /v1/vault/recover and /v1/setup (403 forbidden), and the loopback or
// setup_token rule on POST /v1/setup (403 forbidden; 409 once setup is
// done). The setup body is read once here and handed on unchanged. Without
// an auth.Service in d, unlock_from still applies from cfg and a non
// loopback setup request is refused.
func Gates(cfg config.Config, d Deps) Middleware {
	svc := AuthService(d)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !auth.UnlockFromApplies(r) {
				next.ServeHTTP(w, r)
				return
			}
			var err error
			if svc != nil {
				err = svc.CheckUnlockFrom(r)
			} else {
				err = auth.CheckUnlockFrom(r, cfg)
			}
			if err != nil {
				WriteError(w, err)
				return
			}
			if r.URL.Path == "/v1/setup" {
				if err := setupGate(cfg, svc, r); err != nil {
					WriteError(w, err)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func setupGate(cfg config.Config, svc *auth.Service, r *http.Request) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxGateBody+1))
	if err != nil {
		return model.BadRequest("Could not read the request body.")
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	if len(body) > maxGateBody {
		return model.BadRequest("Request body is too large.")
	}
	var probe struct {
		SetupToken string `json:"setup_token"`
	}
	if len(bytes.TrimSpace(body)) > 0 {
		// A malformed body is the handler's 400 to give; the gate only
		// needs the token when it is there.
		_ = json.Unmarshal(body, &probe)
	}
	if svc == nil {
		if auth.IsLoopbackClient(r, cfg) {
			return nil
		}
		return auth.ErrSetupDenied
	}
	return svc.CheckSetup(r.Context(), r, probe.SetupToken)
}

// Guard enforces the access legend for one route. Non public routes
// authenticate through d.Auth and fail closed (401) when it is missing; a
// caller whose kind or scope is not in a gets 403 scope (tokens) or 403
// forbidden (sessions); cookie authenticated mutations pass the CSRF triple
// check (403 csrf); a U route with a locked or missing vault gets 423.
func Guard(d Deps, a Access) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if a&(S|E|C) != 0 {
				if d.Auth == nil {
					WriteError(w, model.ErrUnauthed)
					return
				}
				p, err := d.Auth.Authenticate(r)
				if err != nil {
					WriteError(w, err)
					return
				}
				if !p.Satisfies(a) {
					if p.Kind == KindToken {
						WriteError(w, model.ErrScope)
					} else {
						WriteError(w, model.ErrForbidden)
					}
					return
				}
				if p.Kind == KindSession {
					if c, ok := d.Auth.(csrfChecker); ok {
						if err := c.CheckCSRF(r); err != nil {
							WriteError(w, err)
							return
						}
					} else if err := auth.CheckCSRF(r, config.Config{}); err != nil {
						WriteError(w, err)
						return
					}
				}
				r = r.WithContext(WithPrincipal(r.Context(), p))
			}
			if a&U != 0 && (d.Vault == nil || d.Vault.Locked()) {
				WriteError(w, model.ErrVaultLocked)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireSession admits only the session cookie (legend S).
func RequireSession(d Deps) Middleware { return Guard(d, S) }

// RequireScope admits only a bearer token with the given scope: "ext"
// (legend E) or "cli" (legend C). Any other scope admits nobody.
func RequireScope(d Deps, scope string) Middleware {
	switch scope {
	case model.ScopeExt:
		return Guard(d, E)
	case model.ScopeCLI:
		return Guard(d, C)
	}
	return func(http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			WriteError(w, model.ErrScope)
		})
	}
}

// RequireUnlocked returns 423 vault_locked while the vault is locked and
// otherwise passes the request through unchanged (legend U alone, for
// handlers that do their own authentication).
func RequireUnlocked(d Deps) Middleware { return Guard(d, U) }

// Public passes every request through (legend P).
func Public(next http.Handler) http.Handler { return next }
