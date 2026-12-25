package httpapi

// Vault routes of docs/SPEC.md section 6: status, unlock, lock, password
// change, recovery key rotation, recovery and the device key. Unlock and
// recover run under the login protections of the auth service (section
// 4.7); the unlock_from gate ran in the middleware chain already.

import (
	"context"
	"net/http"
	"strconv"

	"github.com/SwathiMystery/veil/internal/audit"
	"github.com/SwathiMystery/veil/internal/crypto"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
)

func init() { Register(AreaFunc(registerVault)) }

// registerVault registers this file's routes.
func registerVault(mux *http.ServeMux, d Deps) {
	Handle(mux, d, "GET /v1/vault/status", S|E|C, vaultStatus(d))
	Handle(mux, d, "POST /v1/vault/unlock", S|E|C, vaultUnlock(d))
	Handle(mux, d, "POST /v1/vault/lock", S|E|C, vaultLock(d))
	Handle(mux, d, "POST /v1/vault/password", S|C|U, vaultPassword(d))
	Handle(mux, d, "POST /v1/vault/recovery-key/rotate", S|U, vaultRotateRecovery(d))
	Handle(mux, d, "POST /v1/vault/recover", P, vaultRecover(d))
	Handle(mux, d, "POST /v1/vault/device-key", S|C|U, vaultDeviceKey(d))
}

// vaultStatus is GET /v1/vault/status.
func vaultStatus(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Vault == nil {
			WriteError(w, errNoVault)
			return
		}
		WriteJSON(w, http.StatusOK, d.Vault.Status(r.Context()))
	}
}

// vaultUnlock is POST /v1/vault/unlock. With an auth service the attempt is
// rate limited and audited like a login; without one (tests) the vault is
// asked directly.
func vaultUnlock(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Password string `json:"password"`
		}
		if err := ReadJSON(w, r, &body); err != nil {
			WriteError(w, err)
			return
		}
		if body.Password == "" {
			WriteError(w, model.Invalid(map[string]string{"password": "required"}))
			return
		}
		if d.Vault == nil {
			WriteError(w, errNoVault)
			return
		}
		ctx := r.Context()
		verify := func() error { return d.Vault.Unlock(ctx, []byte(body.Password)) }
		var err error
		if svc := AuthService(d); svc != nil {
			err = svc.Attempt(ctx, r, audit.EventLoginFail, verify)
		} else {
			err = verify()
		}
		if err != nil {
			WriteError(w, mapVaultErr(err, "password"))
			return
		}
		if d.Audit != nil {
			d.Audit.Log(ctx, ActorFrom(ctx), audit.EventUnlock, "")
		}
		NoContent(w)
	}
}

// vaultLock is POST /v1/vault/lock.
func vaultLock(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Vault == nil {
			WriteError(w, errNoVault)
			return
		}
		d.Vault.Lock()
		if d.Audit != nil {
			d.Audit.Log(r.Context(), ActorFrom(r.Context()), audit.EventLock, "")
		}
		NoContent(w)
	}
}

// vaultPassword is POST /v1/vault/password.
func vaultPassword(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			CurrentPassword string   `json:"current_password"`
			NewPassword     string   `json:"new_password"`
			KDF             *kdfBody `json:"kdf"`
		}
		if err := ReadJSON(w, r, &body); err != nil {
			WriteError(w, err)
			return
		}
		fields := map[string]string{}
		if body.CurrentPassword == "" {
			fields["current_password"] = "required"
		}
		if body.NewPassword == "" {
			fields["new_password"] = "required"
		}
		if len(fields) > 0 {
			WriteError(w, model.Invalid(fields))
			return
		}
		if d.Vault == nil {
			WriteError(w, errNoVault)
			return
		}
		ctx := r.Context()
		var params *crypto.Params
		if body.KDF != nil {
			p := body.KDF.params()
			params = &p
		}
		if err := d.Vault.ChangePassword(ctx, []byte(body.CurrentPassword), []byte(body.NewPassword), params); err != nil {
			WriteError(w, mapVaultErr(err, "new_password"))
			return
		}
		if d.Audit != nil {
			d.Audit.Log(ctx, ActorFrom(ctx), audit.EventPasswordChange, "")
		}
		NoContent(w)
	}
}

// vaultRotateRecovery is POST /v1/vault/recovery-key/rotate.
func vaultRotateRecovery(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Password string `json:"password"`
		}
		if err := ReadJSON(w, r, &body); err != nil {
			WriteError(w, err)
			return
		}
		if body.Password == "" {
			WriteError(w, model.Invalid(map[string]string{"password": "required"}))
			return
		}
		if d.Vault == nil {
			WriteError(w, errNoVault)
			return
		}
		ctx := r.Context()
		rk, err := d.Vault.RotateRecoveryKey(ctx, []byte(body.Password))
		if err != nil {
			WriteError(w, mapVaultErr(err, "password"))
			return
		}
		if d.Audit != nil {
			d.Audit.Log(ctx, ActorFrom(ctx), "recovery_key_rotated", "")
		}
		WriteJSON(w, http.StatusOK, recoveryKeyView{rk})
	}
}

type recoveryKeyView struct {
	RecoveryKey string `json:"recovery_key"`
}

// vaultRecover is POST /v1/vault/recover: 5 per hour process wide, then the
// vault sets the new password and rotates the key. Every session and every
// API token (extension, CLI, SMTP) is revoked because the old password is
// presumed lost or compromised, and a token minted under it would otherwise
// keep working; the audit entry records how many tokens were cut.
func vaultRecover(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			RecoveryKey string `json:"recovery_key"`
			NewPassword string `json:"new_password"`
		}
		if err := ReadJSON(w, r, &body); err != nil {
			WriteError(w, err)
			return
		}
		fields := map[string]string{}
		if body.RecoveryKey == "" {
			fields["recovery_key"] = "required"
		}
		if body.NewPassword == "" {
			fields["new_password"] = "required"
		}
		if len(fields) > 0 {
			WriteError(w, model.Invalid(fields))
			return
		}
		if d.Vault == nil {
			WriteError(w, errNoVault)
			return
		}
		ctx := r.Context()
		svc := AuthService(d)
		if svc != nil {
			if err := svc.RecoverLimit(); err != nil {
				WriteError(w, err)
				return
			}
		}
		rk, err := d.Vault.Recover(ctx, body.RecoveryKey, []byte(body.NewPassword))
		if err != nil {
			if d.Audit != nil {
				d.Audit.Log(ctx, ActorFrom(ctx), audit.EventLoginFail, "recovery")
			}
			WriteError(w, mapVaultErr(err, "new_password"))
			return
		}
		if svc != nil {
			if err := svc.RevokeAllSessions(ctx); err != nil && d.Logger != nil {
				d.Logger.Warn("recover: revoke sessions", "err", err)
			}
		}
		detail := ""
		if n, err := revokeAllTokens(ctx, d); err != nil {
			if d.Logger != nil {
				d.Logger.Warn("recover: revoke tokens", "err", err)
			}
		} else {
			detail = "tokens revoked: " + strconv.FormatInt(n, 10)
		}
		if d.Audit != nil {
			d.Audit.Log(ctx, ActorFrom(ctx), audit.EventRecover, detail)
		}
		WriteJSON(w, http.StatusOK, recoveryKeyView{rk})
	}
}

// vaultDeviceKey is POST /v1/vault/device-key.
func vaultDeviceKey(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Password string `json:"password"`
			Enable   bool   `json:"enable"`
		}
		if err := ReadJSON(w, r, &body); err != nil {
			WriteError(w, err)
			return
		}
		if body.Password == "" {
			WriteError(w, model.Invalid(map[string]string{"password": "required"}))
			return
		}
		if d.Vault == nil {
			WriteError(w, errNoVault)
			return
		}
		ctx := r.Context()
		if err := d.Vault.SetDeviceKey(ctx, []byte(body.Password), body.Enable); err != nil {
			WriteError(w, mapVaultErr(err, "password"))
			return
		}
		if d.Audit != nil {
			ev := "device_key_disabled"
			if body.Enable {
				ev = "device_key_enabled"
			}
			d.Audit.Log(ctx, ActorFrom(ctx), ev, "")
		}
		NoContent(w)
	}
}

// revokeAllTokens cuts every live api_token row (store.RevokeAllTokens) and
// returns how many; without a store there is nothing to cut.
func revokeAllTokens(ctx context.Context, d Deps) (int64, error) {
	if d.Store == nil {
		return 0, nil
	}
	return store.RevokeAllTokens(ctx, d.Store.DB, store.Now())
}
