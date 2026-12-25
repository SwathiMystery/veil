package httpapi

// Setup, login, logout and session routes of docs/SPEC.md section 6 (Setup,
// auth, vault table). The middleware chain (middleware.go) has already run
// the unlock_from gate and the loopback or setup_token rule before POST
// /v1/setup, /v1/auth/login, /v1/vault/unlock and /v1/vault/recover reach
// their handlers, so nothing here repeats them.
//
// Shared helpers for the handler files of this area live here too:
// configOf (the config behind the auth service), readJSONOptional, the vault
// error mapping and the meta table reads and writes.

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/SwathiMystery/veil/internal/audit"
	"github.com/SwathiMystery/veil/internal/auth"
	"github.com/SwathiMystery/veil/internal/config"
	"github.com/SwathiMystery/veil/internal/crypto"
	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/vault"
	"github.com/SwathiMystery/veil/internal/version"
)

func init() { Register(AreaFunc(registerSetupAuth)) }

// registerSetupAuth registers this file's routes.
func registerSetupAuth(mux *http.ServeMux, d Deps) {
	Handle(mux, d, "GET /v1/setup", P, setupStatus(d))
	Handle(mux, d, "POST /v1/setup", P, setupCreate(d))
	Handle(mux, d, "POST /v1/auth/login", P, login(d))
	Handle(mux, d, "POST /v1/auth/logout", S, logout(d))
	Handle(mux, d, "GET /v1/auth/session", S|E|C, sessionInfo(d))
	// Deferred to R2 by docs/SCOPE_R1.md.
	Handle(mux, d, "GET /v1/sessions", S, NotImplemented)
	Handle(mux, d, "DELETE /v1/sessions/{id}", S, NotImplemented)
}

// errNoVault is returned when Deps.Vault is missing; it is a wiring error,
// not a client one.
var errNoVault = errors.New("httpapi: no vault configured")

// errNoAuth is returned when a route needs the auth service and Deps.Auth
// is not an Authenticator.
var errNoAuth = errors.New("httpapi: no auth service configured")

// configOf returns the configuration the server runs with: the auth
// service's when present, defaults otherwise (tests without an auth service).
func configOf(d Deps) config.Config {
	if svc := AuthService(d); svc != nil {
		return svc.Config()
	}
	return config.Defaults()
}

// readJSONOptional is ReadJSON for routes whose body may be absent or empty
// (the generators): an empty body leaves dst untouched.
func readJSONOptional(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil || r.ContentLength == 0 {
		return nil
	}
	err := ReadJSON(w, r, dst)
	var me *model.Error
	if errors.As(err, &me) && me.Message == "Request body is empty." {
		return nil
	}
	return err
}

// mapVaultErr turns vault sentinels into the section 6 errors. pwField names
// the body field a too short password is reported on.
func mapVaultErr(err error, pwField string) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, vault.ErrBadPassword):
		return auth.ErrBadPassword
	case errors.Is(err, vault.ErrBadRecoveryKey):
		return &model.Error{Status: http.StatusUnauthorized, Code: "unauthenticated", Message: "The recovery key does not open this vault."}
	case errors.Is(err, vault.ErrPasswordTooShort):
		return model.Invalid(map[string]string{pwField: "must be at least " + strconv.Itoa(vault.MinPasswordLen) + " characters"})
	case errors.Is(err, vault.ErrInitialized):
		return model.Conflict("already_initialized", "The vault is already set up.")
	case errors.Is(err, vault.ErrNoDeviceKey):
		return model.Conflict("no_device_key", "Headless unlock is not enabled.")
	case errors.Is(err, vault.ErrNoDataDir):
		return model.Conflict("no_data_dir", "The server has no data directory for device.key.")
	case errors.Is(err, crypto.ErrParams):
		return model.Invalid(map[string]string{"kdf": kdfBoundsMessage})
	}
	return err
}

// metaGet reads one meta row; "" when absent or without a store.
func metaGet(ctx context.Context, d Deps, key string) string {
	if d.Store == nil {
		return ""
	}
	var v string
	if err := d.Store.DB.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, key).Scan(&v); err != nil {
		return ""
	}
	return v
}

// metaInsertIgnore writes a meta row unless the key exists already (the same
// rows veil init writes).
func metaInsertIgnore(ctx context.Context, d Deps, key, value string) error {
	if d.Store == nil {
		return nil
	}
	_, err := d.Store.DB.ExecContext(ctx, `INSERT OR IGNORE INTO meta (key, value) VALUES (?, ?)`, key, value)
	return err
}

// kdfBoundsMessage is the field error for Argon2 parameters outside the
// bounds crypto.Params.Validate enforces on every write and benchmark.
var kdfBoundsMessage = "mem_kib must be between " + strconv.Itoa(int(crypto.MinMemKiB)) + " and " + strconv.Itoa(int(crypto.MaxMemKiB)) +
	" and time between " + strconv.Itoa(int(crypto.MinTime)) + " and " + strconv.Itoa(int(crypto.MaxTime))

// kdfBody is the optional Argon2 choice of setup and password change.
type kdfBody struct {
	MemKiB uint32 `json:"mem_kib"`
	Time   uint32 `json:"time"`
}

func (k *kdfBody) params() crypto.Params {
	if k == nil {
		return crypto.Params{}
	}
	p := crypto.Params{MemKiB: k.MemKiB, Time: k.Time}
	if p.MemKiB != 0 || p.Time != 0 {
		p.Par = 1
	}
	return p
}

// setupStatus is GET /v1/setup.
func setupStatus(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		initialized := false
		if d.Vault != nil {
			ok, err := d.Vault.Initialized(r.Context())
			if err != nil {
				WriteError(w, err)
				return
			}
			initialized = ok
		}
		needsToken := false
		if svc := AuthService(d); svc != nil {
			needsToken = svc.SetupNeedsToken(r)
		} else {
			needsToken = !auth.IsLoopbackClient(r, configOf(d))
		}
		WriteJSON(w, http.StatusOK, struct {
			Initialized bool `json:"initialized"`
			NeedsToken  bool `json:"needs_token"`
		}{initialized, needsToken})
	}
}

// setupCreate is POST /v1/setup, and POST /v1/setup?benchmark=1 which times
// one Argon2 derivation for the memory slider of the setup screen.
func setupCreate(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if QueryBool(r, "benchmark", false) {
			setupBenchmark(w, r, d)
			return
		}
		var body struct {
			Password   string   `json:"password"`
			KDF        *kdfBody `json:"kdf"`
			SetupToken string   `json:"setup_token"`
		}
		if err := ReadJSON(w, r, &body); err != nil {
			WriteError(w, err)
			return
		}
		if d.Vault == nil {
			WriteError(w, errNoVault)
			return
		}
		ctx := r.Context()
		if ok, err := d.Vault.Initialized(ctx); err != nil {
			WriteError(w, err)
			return
		} else if ok {
			WriteError(w, model.Conflict("already_initialized", "The vault is already set up."))
			return
		}
		if body.Password == "" {
			WriteError(w, model.Invalid(map[string]string{"password": "required"}))
			return
		}
		rk, err := d.Vault.Init(ctx, []byte(body.Password), body.KDF.params())
		if err != nil {
			WriteError(w, mapVaultErr(err, "password"))
			return
		}
		now := strconv.FormatInt(time.Now().Unix(), 10)
		if err := metaInsertIgnore(ctx, d, model.MetaInstanceID, ids.New()); err != nil {
			WriteError(w, err)
			return
		}
		if err := metaInsertIgnore(ctx, d, model.MetaCreatedAt, now); err != nil {
			WriteError(w, err)
			return
		}
		if svc := AuthService(d); svc != nil {
			svc.SetupDone()
		}
		if d.Audit != nil {
			d.Audit.Log(ctx, ActorFrom(ctx), audit.EventSetupOK, "vault created")
		}
		WriteJSON(w, http.StatusCreated, struct {
			RecoveryKey string `json:"recovery_key"`
		}{rk})
	}
}

// setupBenchmark times one KEK derivation with the requested parameters
// through vault.Benchmark, which shares the Argon2 semaphore of unlock: one
// derivation at a time, a short queue, then 503 busy with Retry-After.
// Parameters above the crypto.Params ceiling are a 422 before any work.
func setupBenchmark(w http.ResponseWriter, r *http.Request, d Deps) {
	var body struct {
		KDF *kdfBody `json:"kdf"`
	}
	if err := readJSONOptional(w, r, &body); err != nil {
		WriteError(w, err)
		return
	}
	if d.Vault == nil {
		WriteError(w, errNoVault)
		return
	}
	p := body.KDF.params()
	if p.MemKiB == 0 && p.Time == 0 {
		p = crypto.DefaultParams
	}
	took, err := d.Vault.Benchmark(r.Context(), p)
	if err != nil {
		if errors.Is(err, vault.ErrBusy) {
			err = model.ErrBusy
		}
		WriteError(w, mapVaultErr(err, "password"))
		return
	}
	WriteJSON(w, http.StatusOK, struct {
		MS int64 `json:"ms"`
	}{took.Milliseconds()})
}

// login is POST /v1/auth/login: unlock (or verify when already unlocked),
// then a session cookie.
func login(d Deps) http.HandlerFunc {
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
		svc := AuthService(d)
		if svc == nil {
			WriteError(w, errNoAuth)
			return
		}
		ctx := r.Context()
		wasLocked := d.Vault.Locked()
		sess, err := svc.Login(ctx, r, func() error {
			return d.Vault.Unlock(ctx, []byte(body.Password))
		})
		if err != nil {
			WriteError(w, mapVaultErr(err, "password"))
			return
		}
		if wasLocked && d.Audit != nil {
			d.Audit.Log(ctx, "session:"+short(sess.ID), audit.EventUnlock, "login")
		}
		http.SetCookie(w, svc.SessionCookie(sess))
		WriteJSON(w, http.StatusOK, struct {
			ExpiresAt int64 `json:"expires_at"`
		}{sess.ExpiresAt})
	}
}

// short renders the first 8 characters of an id (the audit actor form).
func short(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// logout is POST /v1/auth/logout.
func logout(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		svc := AuthService(d)
		if svc == nil {
			WriteError(w, errNoAuth)
			return
		}
		if err := svc.Logout(r.Context(), r); err != nil {
			WriteError(w, err)
			return
		}
		http.SetCookie(w, svc.ClearCookie())
		NoContent(w)
	}
}

// sessionView is GET /v1/auth/session.
type sessionView struct {
	Authenticated   bool   `json:"authenticated"`
	Kind            string `json:"kind"`
	Scope           string `json:"scope"`
	Locked          bool   `json:"locked"`
	IdleLockSeconds int64  `json:"idle_lock_seconds"`
	PublicURL       string `json:"public_url"`
	Version         string `json:"version"`
	InstanceID      string `json:"instance_id"`
}

// sessionInfo is GET /v1/auth/session.
func sessionInfo(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, _ := PrincipalFrom(r.Context())
		v := sessionView{
			Authenticated: true,
			Kind:          p.Kind,
			Scope:         p.Scope,
			Locked:        true,
			PublicURL:     configOf(d).PublicURL,
			Version:       version.Version,
			InstanceID:    metaGet(r.Context(), d, model.MetaInstanceID),
		}
		if d.Vault != nil {
			v.Locked = d.Vault.Locked()
			v.IdleLockSeconds = int64(d.Vault.IdleLock() / time.Second)
		}
		WriteJSON(w, http.StatusOK, v)
	}
}
