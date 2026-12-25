package httpapi

// Pairing and token routes of docs/SPEC.md section 6. POST /v1/pairing is
// marked S in the table; section 10 has `veil pair`, so a cli token may call
// it too. POST /v1/pair is public and protected by the per IP limit and the
// five attempts per code inside the auth service.

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/SwathiMystery/veil/internal/auth"
	"github.com/SwathiMystery/veil/internal/model"
)

func init() { Register(AreaFunc(registerTokens)) }

// registerTokens registers this file's routes.
func registerTokens(mux *http.ServeMux, d Deps) {
	Handle(mux, d, "POST /v1/pairing", S|C, pairingCreate(d))
	Handle(mux, d, "POST /v1/pair", P, pairRedeem(d))
	Handle(mux, d, "GET /v1/tokens", S|C, tokensList(d))
	Handle(mux, d, "POST /v1/tokens", S|C, tokensCreate(d))
	Handle(mux, d, "DELETE /v1/tokens/{id}", S|C, tokensRevoke(d))
}

// maxTokenExpiry bounds expires_in_seconds (ten years).
const maxTokenExpiry = 10 * 365 * 24 * time.Hour

// tokenView is one row of GET /v1/tokens.
type tokenView struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Prefix     string `json:"prefix"`
	Scope      string `json:"scope"`
	Origin     string `json:"origin"`
	CreatedAt  int64  `json:"created_at"`
	LastUsedAt int64  `json:"last_used_at"`
	ExpiresAt  int64  `json:"expires_at"`
}

func toTokenView(t model.APIToken) tokenView {
	return tokenView{
		ID: t.ID, Name: t.Name, Prefix: t.Prefix, Scope: t.Scope, Origin: t.Origin,
		CreatedAt: t.CreatedAt, LastUsedAt: t.LastUsedAt, ExpiresAt: t.ExpiresAt,
	}
}

// pairingCreate is POST /v1/pairing.
func pairingCreate(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Name string `json:"name"`
		}
		if err := readJSONOptional(w, r, &body); err != nil {
			WriteError(w, err)
			return
		}
		svc := AuthService(d)
		if svc == nil {
			WriteError(w, errNoAuth)
			return
		}
		ctx := r.Context()
		code, expiresAt, err := svc.CreatePairing(ctx, ActorFrom(ctx), strings.TrimSpace(body.Name))
		if err != nil {
			WriteError(w, err)
			return
		}
		WriteJSON(w, http.StatusCreated, struct {
			Code      string `json:"code"`
			ExpiresAt int64  `json:"expires_at"`
		}{code, expiresAt})
	}
}

// pairRedeem is POST /v1/pair.
func pairRedeem(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Code string `json:"code"`
			Name string `json:"name"`
		}
		if err := ReadJSON(w, r, &body); err != nil {
			WriteError(w, err)
			return
		}
		if strings.TrimSpace(body.Code) == "" {
			WriteError(w, model.Invalid(map[string]string{"code": "required"}))
			return
		}
		svc := AuthService(d)
		if svc == nil {
			WriteError(w, errNoAuth)
			return
		}
		plain, _, err := svc.Pair(r.Context(), r, body.Code, strings.TrimSpace(body.Name))
		if err != nil {
			WriteError(w, err)
			return
		}
		cfg := svc.Config()
		WriteJSON(w, http.StatusCreated, struct {
			Token      string `json:"token"`
			ServerName string `json:"server_name"`
			PublicURL  string `json:"public_url"`
		}{plain, serverName(cfg.PublicURL, r.Host), cfg.PublicURL})
	}
}

// serverName is the host of public_url, or the request host when public_url
// is unset.
func serverName(publicURL, reqHost string) string {
	if publicURL != "" {
		if u, err := url.Parse(publicURL); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	if h, _, ok := strings.Cut(reqHost, ":"); ok && !strings.Contains(reqHost, "]") {
		return h
	}
	return reqHost
}

// tokensList is GET /v1/tokens.
func tokensList(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		svc := AuthService(d)
		if svc == nil {
			WriteError(w, errNoAuth)
			return
		}
		rows, err := svc.Tokens(r.Context())
		if err != nil {
			WriteError(w, err)
			return
		}
		out := make([]tokenView, 0, len(rows))
		for _, t := range rows {
			out = append(out, toTokenView(t))
		}
		WriteArray(w, out)
	}
}

// tokensCreate is POST /v1/tokens: cli or smtp tokens (ext tokens come from
// pairing only).
func tokensCreate(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Name             string `json:"name"`
			Scope            string `json:"scope"`
			ExpiresInSeconds int64  `json:"expires_in_seconds"`
		}
		if err := ReadJSON(w, r, &body); err != nil {
			WriteError(w, err)
			return
		}
		fields := map[string]string{}
		name := strings.TrimSpace(body.Name)
		if name == "" {
			fields["name"] = "required"
		}
		if body.Scope != model.ScopeCLI && body.Scope != model.ScopeSMTP {
			fields["scope"] = "must be cli or smtp"
		}
		if body.ExpiresInSeconds < 0 || time.Duration(body.ExpiresInSeconds)*time.Second > maxTokenExpiry {
			fields["expires_in_seconds"] = "must be between 0 and ten years"
		}
		if len(fields) > 0 {
			WriteError(w, model.Invalid(fields))
			return
		}
		svc := AuthService(d)
		if svc == nil {
			WriteError(w, errNoAuth)
			return
		}
		ctx := r.Context()
		plain, _, err := svc.CreateToken(ctx, ActorFrom(ctx), name, body.Scope, "", time.Duration(body.ExpiresInSeconds)*time.Second)
		if err != nil {
			WriteError(w, err)
			return
		}
		WriteJSON(w, http.StatusCreated, struct {
			Token string `json:"token"`
		}{plain})
	}
}

// tokensRevoke is DELETE /v1/tokens/{id}.
func tokensRevoke(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		svc := AuthService(d)
		if svc == nil {
			WriteError(w, errNoAuth)
			return
		}
		ctx := r.Context()
		if err := svc.RevokeToken(ctx, ActorFrom(ctx), r.PathValue("id")); err != nil {
			WriteError(w, err)
			return
		}
		NoContent(w)
	}
}

// Compile time check that the auth package's error values are model errors
// WriteError can render (ErrBadPassword is used by mapVaultErr).
var _ *model.Error = auth.ErrBadPassword
