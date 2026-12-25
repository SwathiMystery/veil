package vault

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"time"

	"github.com/SwathiMystery/veil/internal/crypto"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
)

// AAD column names of the vault row (section 4.1 fixes the first three).
const (
	colVK       = "vk"
	colRecovery = "recovery"
	colDevice   = "device"
	colMailbox  = "mailbox_priv_enc"
	vaultTable  = "vault"
	vaultRowID  = "1"
)

// loadRow reads the single vault row or returns ErrNotInitialized.
func (v *Vault) loadRow(ctx context.Context) (*model.Vault, error) {
	if v.opts.Store == nil {
		return nil, ErrNotInitialized
	}
	var r model.Vault
	err := v.opts.Store.DB.QueryRowContext(ctx, `SELECT id, kdf, kdf_mem_kib, kdf_time, kdf_par, kdf_salt,
		vk_wrapped, vk_wrapped_recovery, vk_wrapped_device, mailbox_pub, mailbox_priv_enc,
		created_at, password_changed_at, recovery_rotated_at FROM vault WHERE id = 1`).Scan(
		&r.ID, &r.KDF, &r.KDFMemKiB, &r.KDFTime, &r.KDFPar, &r.KDFSalt,
		&r.VKWrapped, &r.VKWrappedRecovery, &r.VKWrappedDevice, &r.MailboxPub, &r.MailboxPrivEnc,
		&r.CreatedAt, &r.PasswordChangedAt, &r.RecoveryRotatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotInitialized
	}
	if err != nil {
		return nil, fmt.Errorf("vault: load: %w", err)
	}
	return &r, nil
}

// rowParams returns the Argon2 parameters stored in the vault row.
func rowParams(r *model.Vault) crypto.Params {
	return crypto.Params{MemKiB: uint32(r.KDFMemKiB), Time: uint32(r.KDFTime), Par: uint32(r.KDFPar)}
}

// MailboxPub returns the plaintext X25519 mailbox public key used to seal M
// class rows while locked.
func (v *Vault) MailboxPub(ctx context.Context) ([]byte, error) {
	v.mu.RLock()
	if len(v.mailboxPub) == crypto.PubSize {
		pub := append([]byte(nil), v.mailboxPub...)
		v.mu.RUnlock()
		return pub, nil
	}
	v.mu.RUnlock()
	if v.opts.Store == nil {
		return nil, ErrNotInitialized
	}
	var pub []byte
	err := v.opts.Store.DB.QueryRowContext(ctx, "SELECT mailbox_pub FROM vault WHERE id = 1").Scan(&pub)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotInitialized
	}
	if err != nil {
		return nil, fmt.Errorf("vault: mailbox_pub: %w", err)
	}
	v.mu.Lock()
	v.mailboxPub = append([]byte(nil), pub...)
	v.mu.Unlock()
	return pub, nil
}

// acquireArgon admits one Argon2 derivation: ArgonConcurrency run at once,
// ArgonQueue wait, anyone beyond that gets ErrBusy immediately. The
// returned release must be called once.
func (v *Vault) acquireArgon(ctx context.Context) (release func(), err error) {
	if err := ctx.Err(); err != nil {
		// A caller that already went away never starts a derivation.
		return nil, err
	}
	if int(v.argonWaiting.Add(1)) > ArgonConcurrency+ArgonQueue {
		v.argonWaiting.Add(-1)
		return nil, ErrBusy
	}
	select {
	case v.argonSem <- struct{}{}:
		return func() {
			<-v.argonSem
			v.argonWaiting.Add(-1)
		}, nil
	case <-ctx.Done():
		v.argonWaiting.Add(-1)
		return nil, ctx.Err()
	}
}

// deriveKEK runs crypto.DeriveKEK under the semaphore.
func (v *Vault) deriveKEK(ctx context.Context, password, salt []byte, p crypto.Params) ([]byte, error) {
	release, err := v.acquireArgon(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	return crypto.DeriveKEK(password, salt, p), nil
}

// Benchmark times one KEK derivation with p under the same Argon2 semaphore
// as Unlock (POST /v1/setup?benchmark=1 feeds the memory slider of the setup
// screen). Zero Par means 1. p is checked against the floor and the ceiling
// of crypto.Params.Validate first, so a stray request cannot pin the server
// with a huge derivation; ErrBusy means the queue is full (503).
func (v *Vault) Benchmark(ctx context.Context, p crypto.Params) (time.Duration, error) {
	if p.Par == 0 {
		p.Par = 1
	}
	if err := p.Validate(); err != nil {
		return 0, err
	}
	salt, err := crypto.NewSalt()
	if err != nil {
		return 0, err
	}
	release, err := v.acquireArgon(ctx)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	k := crypto.DeriveKEK([]byte("benchmark"), salt, p)
	d := time.Since(start)
	release()
	crypto.Zero(k)
	return d, nil
}

// openVK derives KEK from password and opens vk_wrapped. The caller zeroes
// the returned VK.
func (v *Vault) openVK(ctx context.Context, password []byte, r *model.Vault) ([]byte, error) {
	kek, err := v.deriveKEK(ctx, password, r.KDFSalt, rowParams(r))
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(kek)
	vk, err := crypto.Unwrap(kek, r.VKWrapped, crypto.AAD(vaultTable, vaultRowID, colVK))
	if err != nil {
		if errors.Is(err, crypto.ErrTamper) {
			return nil, ErrBadPassword
		}
		return nil, fmt.Errorf("vault: open vk: %w", err)
	}
	return vk, nil
}

// wrapVK wraps VK under a fresh KEK from password with p and a new salt.
func (v *Vault) wrapVK(ctx context.Context, password, vk []byte, p crypto.Params) (salt, wrapped []byte, err error) {
	salt, err = crypto.NewSalt()
	if err != nil {
		return nil, nil, err
	}
	kek, err := v.deriveKEK(ctx, password, salt, p)
	if err != nil {
		return nil, nil, err
	}
	defer crypto.Zero(kek)
	wrapped, err = crypto.Wrap(kek, vk, crypto.AAD(vaultTable, vaultRowID, colVK))
	if err != nil {
		return nil, nil, err
	}
	return salt, wrapped, nil
}

// wrapRecovery issues a new RK and wraps VK under HKDF(RK).
func wrapRecovery(vk []byte) (rk, wrapped []byte, err error) {
	rk, err = crypto.NewRecoveryKey()
	if err != nil {
		return nil, nil, err
	}
	rkek := crypto.RecoveryKEK(rk)
	defer crypto.Zero(rkek)
	wrapped, err = crypto.Wrap(rkek, vk, crypto.AAD(vaultTable, vaultRowID, colRecovery))
	if err != nil {
		return nil, nil, err
	}
	return rk, wrapped, nil
}

// fillParams takes p with zero fields replaced from base, then validates
// against the floor and the ceiling of crypto.Params.Validate.
func fillParams(p, base crypto.Params) (crypto.Params, error) {
	if p.MemKiB == 0 {
		p.MemKiB = base.MemKiB
	}
	if p.Time == 0 {
		p.Time = base.Time
	}
	if p.Par == 0 {
		p.Par = base.Par
	}
	if err := p.Validate(); err != nil {
		return p, err
	}
	return p, nil
}

func checkPassword(pw []byte) error {
	if len(pw) < MinPasswordLen {
		return ErrPasswordTooShort
	}
	return nil
}

// Init creates the vault row at first run: random VK, RK and mailbox
// keypair, KEK from the password with p (zero fields take the defaults,
// then the floor is enforced), and returns the recovery key in its display
// form, shown once. The vault is left unlocked because the keys are already
// in hand; the setup flow then creates a session with the same password.
func (v *Vault) Init(ctx context.Context, password []byte, p crypto.Params) (recoveryKey string, err error) {
	if v.opts.Store == nil {
		return "", ErrNotInitialized
	}
	if err := checkPassword(password); err != nil {
		return "", err
	}
	p, err = fillParams(p, crypto.DefaultParams)
	if err != nil {
		return "", err
	}
	if ok, err := v.Initialized(ctx); err != nil {
		return "", err
	} else if ok {
		return "", ErrInitialized
	}
	vk, err := crypto.NewKey()
	if err != nil {
		return "", err
	}
	defer crypto.Zero(vk)
	salt, vkWrapped, err := v.wrapVK(ctx, password, vk, p)
	if err != nil {
		return "", err
	}
	rk, rkWrapped, err := wrapRecovery(vk)
	if err != nil {
		return "", err
	}
	defer crypto.Zero(rk)
	pub, priv, err := crypto.GenerateMailboxKey()
	if err != nil {
		return "", err
	}
	defer crypto.Zero(priv)
	privEnc, err := crypto.Wrap(vk, priv, crypto.AAD(vaultTable, vaultRowID, colMailbox))
	if err != nil {
		return "", err
	}
	now := store.Now()
	_, err = v.opts.Store.DB.ExecContext(ctx, `INSERT INTO vault (id, kdf, kdf_mem_kib, kdf_time, kdf_par, kdf_salt,
		vk_wrapped, vk_wrapped_recovery, vk_wrapped_device, mailbox_pub, mailbox_priv_enc,
		created_at, password_changed_at, recovery_rotated_at)
		VALUES (1, 'argon2id', ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?)`,
		p.MemKiB, p.Time, p.Par, salt, vkWrapped, rkWrapped, pub, privEnc, now, now, now)
	if err != nil {
		if store.IsUnique(err) {
			return "", ErrInitialized
		}
		return "", fmt.Errorf("vault: init: %w", err)
	}
	v.log.Info("vault initialized", "mem_kib", p.MemKiB, "time", p.Time, "par", p.Par)
	v.mu.Lock()
	v.mailboxPub = append([]byte(nil), pub...)
	v.mu.Unlock()
	if err := v.unlockWith(ctx, vk, privEnc); err != nil {
		return "", err
	}
	return crypto.FormatRecoveryKey(rk), nil
}

// Unlock derives KEK under the Argon2 semaphore, opens vk_wrapped, derives
// RecordKey, opens mailbox_priv_enc, builds the site index, starts the M to V
// sweep and the idle timer. ErrBusy means the queue is full (503). When the
// vault is already unlocked, Unlock only verifies the password (the login
// while unlocked path of section 4.5) and leaves the state alone.
func (v *Vault) Unlock(ctx context.Context, password []byte) error {
	r, err := v.loadRow(ctx)
	if err != nil {
		return err
	}
	vk, err := v.openVK(ctx, password, r)
	if err != nil {
		return err
	}
	defer crypto.Zero(vk)
	if !v.Locked() {
		return nil
	}
	return v.unlockWith(ctx, vk, r.MailboxPrivEnc)
}

// UnlockWithDevice is Unlock through data/device.key without Argon2.
func (v *Vault) UnlockWithDevice(ctx context.Context) error {
	if !v.Locked() {
		return nil
	}
	if v.opts.DataDir == "" {
		return ErrNoDeviceKey
	}
	dk, err := os.ReadFile(v.deviceKeyPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrNoDeviceKey
		}
		return fmt.Errorf("vault: read device key: %w", err)
	}
	defer crypto.Zero(dk)
	if len(dk) != crypto.KeySize {
		return fmt.Errorf("%w: device.key has %d bytes", ErrNoDeviceKey, len(dk))
	}
	r, err := v.loadRow(ctx)
	if err != nil {
		return err
	}
	if len(r.VKWrappedDevice) == 0 {
		return ErrNoDeviceKey
	}
	vk, err := crypto.Unwrap(dk, r.VKWrappedDevice, crypto.AAD(vaultTable, vaultRowID, colDevice))
	if err != nil {
		if errors.Is(err, crypto.ErrTamper) {
			return fmt.Errorf("vault: device key does not open the vault: %w", ErrTamper)
		}
		return fmt.Errorf("vault: open device wrap: %w", err)
	}
	defer crypto.Zero(vk)
	return v.unlockWith(ctx, vk, r.MailboxPrivEnc)
}

// unlockWith installs the unlocked state from VK: RecordKey, mailbox private
// key, site index, sweep, idle timer. vk is zeroed by the caller.
func (v *Vault) unlockWith(ctx context.Context, vk, mailboxPrivEnc []byte) error {
	priv, err := crypto.Unwrap(vk, mailboxPrivEnc, crypto.AAD(vaultTable, vaultRowID, colMailbox))
	if err != nil {
		if errors.Is(err, crypto.ErrTamper) {
			return fmt.Errorf("vault: mailbox key: %w", ErrTamper)
		}
		return fmt.Errorf("vault: mailbox key: %w", err)
	}
	rk := crypto.RecordKey(vk)
	now := time.Now()
	v.mu.Lock()
	if !v.locked {
		// Lost a race with another unlock; keep the existing state.
		v.mu.Unlock()
		crypto.Zero(priv)
		crypto.Zero(rk)
		return nil
	}
	v.recordKey = rk
	v.mailboxPriv = priv
	v.locked = false
	v.unlockedAt = now
	v.lastSecretUse = now
	v.unlockGen++
	v.siteIndex = map[string][]string{}
	v.mu.Unlock()
	// The index must be complete whatever happens to the caller: a client
	// that disconnects during the login request must not leave an unlocked
	// vault with a partial index until the next unlock.
	v.buildSiteIndex(context.WithoutCancel(ctx))
	v.mu.Lock()
	v.armIdleLocked()
	onUnlock := v.opts.OnUnlock
	v.mu.Unlock()
	v.startSweep()
	v.log.Info("vault unlocked")
	if onUnlock != nil {
		go onUnlock()
	}
	debug.FreeOSMemory()
	return nil
}

// buildSiteIndex reads every live identity's sites and fills the index.
func (v *Vault) buildSiteIndex(ctx context.Context) {
	if v.opts.Store == nil {
		return
	}
	rows, err := v.opts.Store.DB.QueryContext(ctx, "SELECT id, sites_enc FROM identity WHERE deleted_at IS NULL")
	if err != nil {
		v.log.Warn("vault: site index query failed", "err", err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var blob []byte
		if err := rows.Scan(&id, &blob); err != nil {
			v.log.Warn("vault: site index scan failed", "err", err)
			return
		}
		pt, err := v.Dec("identity", id, "sites_enc", blob)
		if err != nil {
			if errors.Is(err, ErrLocked) {
				return
			}
			continue // already logged when tampered
		}
		var sites []string
		if err := json.Unmarshal(pt, &sites); err != nil {
			v.log.Warn("vault: sites_enc is not a JSON array", "id", id)
			continue
		}
		v.SiteSet(id, SiteKeys(sites))
	}
	if err := rows.Err(); err != nil {
		v.log.Warn("vault: site index rows failed", "err", err)
	}
}

// ChangePassword re-wraps VK under a KEK from next (new salt, optionally new
// params; zero fields of p keep the stored values); no record is touched.
func (v *Vault) ChangePassword(ctx context.Context, current, next []byte, p *crypto.Params) error {
	if err := checkPassword(next); err != nil {
		return err
	}
	r, err := v.loadRow(ctx)
	if err != nil {
		return err
	}
	params := rowParams(r)
	if p != nil {
		params, err = fillParams(*p, params)
		if err != nil {
			return err
		}
	}
	vk, err := v.openVK(ctx, current, r)
	if err != nil {
		return err
	}
	defer crypto.Zero(vk)
	salt, wrapped, err := v.wrapVK(ctx, next, vk, params)
	if err != nil {
		return err
	}
	_, err = v.opts.Store.DB.ExecContext(ctx, `UPDATE vault SET kdf_mem_kib = ?, kdf_time = ?, kdf_par = ?, kdf_salt = ?,
		vk_wrapped = ?, password_changed_at = ? WHERE id = 1`,
		params.MemKiB, params.Time, params.Par, salt, wrapped, store.Now())
	if err != nil {
		return fmt.Errorf("vault: change password: %w", err)
	}
	v.log.Info("vault password changed")
	return nil
}

// RotateRecoveryKey issues a new RK after checking the password and returns
// its display form.
func (v *Vault) RotateRecoveryKey(ctx context.Context, password []byte) (string, error) {
	r, err := v.loadRow(ctx)
	if err != nil {
		return "", err
	}
	vk, err := v.openVK(ctx, password, r)
	if err != nil {
		return "", err
	}
	defer crypto.Zero(vk)
	rk, wrapped, err := wrapRecovery(vk)
	if err != nil {
		return "", err
	}
	defer crypto.Zero(rk)
	_, err = v.opts.Store.DB.ExecContext(ctx, "UPDATE vault SET vk_wrapped_recovery = ?, recovery_rotated_at = ? WHERE id = 1", wrapped, store.Now())
	if err != nil {
		return "", fmt.Errorf("vault: rotate recovery key: %w", err)
	}
	v.log.Info("vault recovery key rotated")
	return crypto.FormatRecoveryKey(rk), nil
}

// Recover opens vk_wrapped_recovery with recoveryKey (any spacing or
// hyphens), sets newPassword (stored Argon2 parameters kept), rotates RK and
// returns the new RK once. The lock state is not changed; the caller logs
// in with the new password.
func (v *Vault) Recover(ctx context.Context, recoveryKey string, newPassword []byte) (string, error) {
	if err := checkPassword(newPassword); err != nil {
		return "", err
	}
	rk, err := crypto.DecodeRecoveryKey(recoveryKey)
	if err != nil {
		return "", ErrBadRecoveryKey
	}
	defer crypto.Zero(rk)
	r, err := v.loadRow(ctx)
	if err != nil {
		return "", err
	}
	rkek := crypto.RecoveryKEK(rk)
	vk, err := crypto.Unwrap(rkek, r.VKWrappedRecovery, crypto.AAD(vaultTable, vaultRowID, colRecovery))
	crypto.Zero(rkek)
	if err != nil {
		if errors.Is(err, crypto.ErrTamper) {
			return "", ErrBadRecoveryKey
		}
		return "", fmt.Errorf("vault: open recovery wrap: %w", err)
	}
	defer crypto.Zero(vk)
	salt, wrapped, err := v.wrapVK(ctx, newPassword, vk, rowParams(r))
	if err != nil {
		return "", err
	}
	newRK, rkWrapped, err := wrapRecovery(vk)
	if err != nil {
		return "", err
	}
	defer crypto.Zero(newRK)
	now := store.Now()
	_, err = v.opts.Store.DB.ExecContext(ctx, `UPDATE vault SET kdf_salt = ?, vk_wrapped = ?, vk_wrapped_recovery = ?,
		password_changed_at = ?, recovery_rotated_at = ? WHERE id = 1`, salt, wrapped, rkWrapped, now, now)
	if err != nil {
		return "", fmt.Errorf("vault: recover: %w", err)
	}
	v.log.Info("vault recovered with recovery key")
	return crypto.FormatRecoveryKey(newRK), nil
}

// SetDeviceKey writes data/device.key and vk_wrapped_device (enable) or
// deletes both (disable) after checking the password.
func (v *Vault) SetDeviceKey(ctx context.Context, password []byte, enable bool) error {
	r, err := v.loadRow(ctx)
	if err != nil {
		return err
	}
	vk, err := v.openVK(ctx, password, r)
	if err != nil {
		return err
	}
	defer crypto.Zero(vk)
	if !enable {
		if _, err := v.opts.Store.DB.ExecContext(ctx, "UPDATE vault SET vk_wrapped_device = NULL WHERE id = 1"); err != nil {
			return fmt.Errorf("vault: disable device key: %w", err)
		}
		if v.opts.DataDir != "" {
			if err := os.Remove(v.deviceKeyPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("vault: remove device key: %w", err)
			}
		}
		v.log.Info("vault device key disabled")
		return nil
	}
	if v.opts.DataDir == "" {
		return ErrNoDataDir
	}
	dk, err := crypto.NewKey()
	if err != nil {
		return err
	}
	defer crypto.Zero(dk)
	wrapped, err := crypto.Wrap(dk, vk, crypto.AAD(vaultTable, vaultRowID, colDevice))
	if err != nil {
		return err
	}
	if err := writeFile0600(v.deviceKeyPath(), dk); err != nil {
		return fmt.Errorf("vault: write device key: %w", err)
	}
	if _, err := v.opts.Store.DB.ExecContext(ctx, "UPDATE vault SET vk_wrapped_device = ? WHERE id = 1", wrapped); err != nil {
		_ = os.Remove(v.deviceKeyPath())
		return fmt.Errorf("vault: enable device key: %w", err)
	}
	v.log.Info("vault device key enabled")
	return nil
}

// writeFile0600 writes data to path atomically (temp file plus rename) with
// mode 0600.
func writeFile0600(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// VerifyPassword re-derives KEK and opens vk_wrapped without changing state;
// export and the login-while-unlocked path use it.
func (v *Vault) VerifyPassword(ctx context.Context, password []byte) error {
	r, err := v.loadRow(ctx)
	if err != nil {
		return err
	}
	vk, err := v.openVK(ctx, password, r)
	if err != nil {
		return err
	}
	crypto.Zero(vk)
	return nil
}
