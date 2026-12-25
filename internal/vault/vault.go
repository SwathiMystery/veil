// Package vault owns the lock state machine of docs/SPEC.md section 4.3 and
// the three key classes: V rows under RecordKey while unlocked, M rows sealed
// to the mailbox key while locked, S rows under the service key at any time.
//
// Files: vault.go (state, Lock, Status, site index), unlock.go (Init,
// Unlock, device key, password operations, the Argon2 semaphore), enc.go
// (Enc, Dec, EncS, DecS, HMAC), sweep.go (the M to V sweep after unlock) and
// sites.go (eTLD+1 normalization). Every exported signature of
// docs/CONTRACTS.md is kept because httpapi, identity, mail and the CLI code
// against it.
package vault

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SwathiMystery/veil/internal/crypto"
	"github.com/SwathiMystery/veil/internal/store"
)

// Errors returned by the vault. httpapi.WriteError maps ErrLocked to 423
// vault_locked, ErrBusy to 503 busy with Retry-After 5 and ErrNotImplemented
// to 501 not_implemented.
var (
	ErrLocked         = errors.New("vault: locked")
	ErrNotImplemented = errors.New("vault: not implemented")
	ErrBusy           = errors.New("vault: busy")
	ErrNotInitialized = errors.New("vault: not initialized")
	ErrInitialized    = errors.New("vault: already initialized")
	ErrBadPassword    = errors.New("vault: wrong password or corrupt vault")
	ErrNoDeviceKey    = errors.New("vault: no device key")
	ErrTamper         = crypto.ErrTamper
	// ErrBadRecoveryKey is returned by Recover when the key is malformed or
	// does not open the vault.
	ErrBadRecoveryKey = errors.New("vault: recovery key does not open the vault")
	// ErrPasswordTooShort is returned by Init, ChangePassword and Recover for
	// a master password under MinPasswordLen bytes.
	ErrPasswordTooShort = errors.New("vault: password too short")
	// ErrNoDataDir is returned by SetDeviceKey when Options.DataDir is empty.
	ErrNoDataDir = errors.New("vault: no data directory for device.key")
)

// MinPasswordLen is the shortest master password the vault accepts. The
// spec leaves the floor to the UI strength meter; the server keeps a plain
// length check so an empty or one character password can never be set.
const MinPasswordLen = 8

// File names inside the data directory.
const (
	ServiceKeyFile = "service.key"
	DeviceKeyFile  = "device.key"
)

// Idle lock bounds (section 4.3): 0 means never, otherwise 60 to 604800 s.
const (
	DefaultIdleLock = 43200 * time.Second
	MinIdleLock     = 60 * time.Second
	MaxIdleLock     = 604800 * time.Second
)

// Argon2 admission (section 4.3): one derivation at a time, four waiting,
// then ErrBusy.
const (
	ArgonConcurrency = 1
	ArgonQueue       = 4
)

// Status is the payload of GET /v1/vault/status.
type Status struct {
	Initialized   bool  `json:"initialized"`
	Locked        bool  `json:"locked"`
	UnlockedSince int64 `json:"unlocked_since"`
	LockAt        int64 `json:"lock_at"`
	DeviceKey     bool  `json:"device_key"`
}

// Options configure New.
type Options struct {
	Store *store.Store
	// DataDir holds service.key and the optional device.key.
	DataDir string
	// ServiceKey is SK, 32 bytes, loaded by the caller from VEIL_SERVICE_KEY
	// or the key file.
	ServiceKey []byte
	// IdleLock is idle_lock_seconds as a duration; 0 never locks. It can be
	// changed later with SetIdleLock when the setting changes.
	IdleLock time.Duration
	Logger   *slog.Logger
	// OnLock, when set, runs after every Lock (sessions can react).
	OnLock func()
	// OnUnlock, when set, runs in its own goroutine after every successful
	// Unlock, UnlockWithDevice or Init (held mail of contacts approved
	// while locked is forwarded by it). SetOnUnlock changes it later.
	OnUnlock func()
}

// Vault is the process wide vault state. One instance per process.
type Vault struct {
	mu   sync.RWMutex
	opts Options
	log  *slog.Logger

	sk            []byte
	locked        bool
	recordKey     []byte
	mailboxPriv   []byte
	mailboxPub    []byte
	siteIndex     map[string][]string // eTLD+1 to identity ids
	unlockedAt    time.Time
	lastSecretUse time.Time
	idleTimer     *time.Timer
	idleLock      time.Duration
	// unlockGen increments on every unlock so a timer or sweep started by an
	// earlier unlock cannot act on a later one.
	unlockGen uint64

	argonSem     chan struct{}
	argonWaiting atomic.Int32
	sweepWG      sync.WaitGroup
}

// New builds a locked vault. ServiceKey must be 32 bytes.
func New(opts Options) (*Vault, error) {
	if len(opts.ServiceKey) != crypto.KeySize {
		return nil, fmt.Errorf("vault: service key must be %d bytes, got %d", crypto.KeySize, len(opts.ServiceKey))
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	sk := make([]byte, crypto.KeySize)
	copy(sk, opts.ServiceKey)
	return &Vault{
		opts:      opts,
		log:       opts.Logger,
		sk:        sk,
		locked:    true,
		siteIndex: map[string][]string{},
		idleLock:  opts.IdleLock,
		argonSem:  make(chan struct{}, ArgonConcurrency),
	}, nil
}

// Initialized reports whether the vault row exists.
func (v *Vault) Initialized(ctx context.Context) (bool, error) {
	if v.opts.Store == nil {
		return false, ErrNotInitialized
	}
	var n int
	if err := v.opts.Store.DB.QueryRowContext(ctx, "SELECT count(*) FROM vault WHERE id = 1").Scan(&n); err != nil {
		return false, fmt.Errorf("vault: initialized: %w", err)
	}
	return n == 1, nil
}

// Lock zeroes RecordKey and the mailbox private key, drops the site index
// and cancels the idle timer. Safe to call when already locked.
func (v *Vault) Lock() {
	v.mu.Lock()
	wasLocked := v.locked
	crypto.Zero(v.recordKey)
	crypto.Zero(v.mailboxPriv)
	v.recordKey = nil
	v.mailboxPriv = nil
	v.siteIndex = map[string][]string{}
	v.locked = true
	v.unlockedAt = time.Time{}
	if v.idleTimer != nil {
		v.idleTimer.Stop()
		v.idleTimer = nil
	}
	v.mu.Unlock()
	if !wasLocked {
		v.log.Info("vault locked")
		if v.opts.OnLock != nil {
			v.opts.OnLock()
		}
	}
}

// SetOnUnlock replaces Options.OnUnlock. The composition root calls it once
// the mail engine exists, since the vault is built before the services
// that react to an unlock.
func (v *Vault) SetOnUnlock(fn func()) {
	v.mu.Lock()
	v.opts.OnUnlock = fn
	v.mu.Unlock()
}

// Locked reports the lock state.
func (v *Vault) Locked() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.locked
}

// Touch records a secret use for the idle timer.
func (v *Vault) Touch() {
	v.mu.Lock()
	v.lastSecretUse = time.Now()
	v.mu.Unlock()
}

// IdleLock returns the current idle lock duration (0 means never).
func (v *Vault) IdleLock() time.Duration {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.idleLock
}

// SetIdleLock changes the idle lock duration at runtime (the settings
// service calls it when idle_lock_seconds changes). 0 disables the timer;
// otherwise the timer is re-armed against the last secret use.
func (v *Vault) SetIdleLock(d time.Duration) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.idleLock = d
	if v.idleTimer != nil {
		v.idleTimer.Stop()
		v.idleTimer = nil
	}
	if !v.locked {
		v.armIdleLocked()
	}
}

// armIdleLocked starts the idle timer; the caller holds v.mu.
func (v *Vault) armIdleLocked() {
	if v.idleLock <= 0 {
		return
	}
	gen := v.unlockGen
	wait := time.Until(v.lastSecretUse.Add(v.idleLock))
	if wait < 0 {
		wait = 0
	}
	v.idleTimer = time.AfterFunc(wait, func() { v.idleFire(gen) })
}

// idleFire runs when the timer expires: lock if the deadline really passed,
// otherwise re-arm for the remaining time (Touch moved the deadline).
func (v *Vault) idleFire(gen uint64) {
	v.mu.Lock()
	if v.locked || gen != v.unlockGen || v.idleLock <= 0 {
		v.mu.Unlock()
		return
	}
	deadline := v.lastSecretUse.Add(v.idleLock)
	if time.Now().Before(deadline) {
		v.idleTimer = time.AfterFunc(time.Until(deadline), func() { v.idleFire(gen) })
		v.mu.Unlock()
		return
	}
	v.mu.Unlock()
	v.log.Info("vault idle timeout")
	v.Lock()
}

// Status returns the state for GET /v1/vault/status. LockAt is 0 when the
// idle lock is off or the vault is locked.
func (v *Vault) Status(ctx context.Context) Status {
	init, _ := v.Initialized(ctx)
	dk := v.deviceKeyPresent(ctx)
	v.mu.RLock()
	defer v.mu.RUnlock()
	st := Status{Initialized: init, Locked: v.locked, DeviceKey: dk}
	if !v.locked {
		st.UnlockedSince = v.unlockedAt.Unix()
		if v.idleLock > 0 {
			st.LockAt = v.lastSecretUse.Add(v.idleLock).Unix()
		}
	}
	return st
}

// deviceKeyPresent reports whether data/device.key exists and the vault row
// carries vk_wrapped_device.
func (v *Vault) deviceKeyPresent(ctx context.Context) bool {
	if v.opts.DataDir == "" || v.opts.Store == nil {
		return false
	}
	if _, err := os.Stat(v.deviceKeyPath()); err != nil {
		return false
	}
	var n int
	err := v.opts.Store.DB.QueryRowContext(ctx, "SELECT count(*) FROM vault WHERE id = 1 AND vk_wrapped_device IS NOT NULL").Scan(&n)
	return err == nil && n == 1
}

func (v *Vault) deviceKeyPath() string {
	return filepath.Join(v.opts.DataDir, DeviceKeyFile)
}

// SiteLookup returns the identity ids whose sites map to etld1 (as returned
// by SiteKey). Empty while locked.
func (v *Vault) SiteLookup(etld1 string) []string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	ids := v.siteIndex[etld1]
	if len(ids) == 0 {
		return nil
	}
	return append([]string(nil), ids...)
}

// SiteSet replaces the index entries of identityID with sites (already
// normalized with SiteKey by the identity service). An empty list removes
// the identity from the index. No-op while locked.
func (v *Vault) SiteSet(identityID string, sites []string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.locked {
		return
	}
	for host, ids := range v.siteIndex {
		kept := ids[:0]
		for _, id := range ids {
			if id != identityID {
				kept = append(kept, id)
			}
		}
		if len(kept) == 0 {
			delete(v.siteIndex, host)
		} else {
			v.siteIndex[host] = kept
		}
	}
	seen := map[string]bool{}
	for _, s := range sites {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		v.siteIndex[s] = append(v.siteIndex[s], identityID)
	}
}

// WaitSweep blocks until the M to V sweep started by the last unlock has
// finished. Tests and a graceful shutdown use it.
func (v *Vault) WaitSweep() {
	v.sweepWG.Wait()
}
