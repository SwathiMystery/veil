package vault

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/SwathiMystery/veil/internal/crypto"
)

// Enc encrypts a [V/M] column value: V under RecordKey when unlocked, M
// sealed to the mailbox key when locked. table, id and col build the AAD.
// While locked and before Init there is no mailbox key, so Enc returns
// ErrNotInitialized.
func (v *Vault) Enc(table, id, col string, pt []byte) ([]byte, error) {
	aad := crypto.AAD(table, id, col)
	v.mu.RLock()
	if !v.locked {
		defer v.mu.RUnlock()
		return crypto.WrapClass(crypto.ClassV, v.recordKey, pt, aad)
	}
	v.mu.RUnlock()
	pub, err := v.MailboxPub(context.Background())
	if err != nil {
		return nil, err
	}
	return crypto.Seal(pub, pt, aad)
}

// Dec decrypts a V, M or S blob. It returns ErrLocked when the vault is
// locked and the blob needs RecordKey (V) or the mailbox private key (M).
// A tag failure is logged at warn with table and row id and returned as
// ErrTamper. Decrypting a V or M blob counts as a secret use for the idle
// timer.
func (v *Vault) Dec(table, id, col string, blob []byte) ([]byte, error) {
	class, err := crypto.ClassOf(blob)
	if err != nil {
		return nil, fmt.Errorf("vault: %s %s %s: %w", table, id, col, err)
	}
	aad := crypto.AAD(table, id, col)
	var pt []byte
	switch class {
	case crypto.ClassS:
		return v.DecS(table, id, col, blob)
	case crypto.ClassV:
		v.mu.RLock()
		if v.locked {
			v.mu.RUnlock()
			return nil, ErrLocked
		}
		pt, err = crypto.UnwrapClass(crypto.ClassV, v.recordKey, blob, aad)
		v.mu.RUnlock()
	case crypto.ClassM:
		v.mu.RLock()
		if v.locked {
			v.mu.RUnlock()
			return nil, ErrLocked
		}
		pt, err = crypto.Open(v.mailboxPriv, blob, aad)
		v.mu.RUnlock()
	default:
		return nil, fmt.Errorf("vault: %s %s %s: %w", table, id, col, crypto.ErrClass)
	}
	if err != nil {
		if errors.Is(err, crypto.ErrTamper) {
			v.log.Warn("vault: authentication failed", "table", table, "id", id, "column", col)
			return nil, fmt.Errorf("vault: %s %s %s: %w", table, id, col, ErrTamper)
		}
		return nil, fmt.Errorf("vault: %s %s %s: %w", table, id, col, err)
	}
	v.mu.Lock()
	v.lastSecretUse = time.Now()
	v.mu.Unlock()
	return pt, nil
}

// EncS encrypts an S class value under the service key; works while locked.
func (v *Vault) EncS(table, id, col string, pt []byte) ([]byte, error) {
	return crypto.WrapClass(crypto.ClassS, v.sk, pt, crypto.AAD(table, id, col))
}

// DecS decrypts an S class value under the service key; works while locked.
func (v *Vault) DecS(table, id, col string, blob []byte) ([]byte, error) {
	pt, err := crypto.UnwrapClass(crypto.ClassS, v.sk, blob, crypto.AAD(table, id, col))
	if errors.Is(err, crypto.ErrTamper) {
		v.log.Warn("vault: authentication failed", "table", table, "id", id, "column", col)
	}
	return pt, err
}

// HMAC returns HMAC-SHA256(SK, data), the keyed hash for low entropy codes
// (pairing codes, destination codes) and view tokens (section 4.6, 7.10).
func (v *Vault) HMAC(data []byte) []byte {
	m := hmac.New(sha256.New, v.sk)
	m.Write(data)
	return m.Sum(nil)
}

// EncString and DecString are the string conveniences every service uses
// for TEXT values stored in _enc columns. DecString of a nil or empty blob
// is "" with no error (a NULL column).
func (v *Vault) EncString(table, id, col, s string) ([]byte, error) {
	return v.Enc(table, id, col, []byte(s))
}

// DecString decrypts a blob to a string; nil or empty input is "".
func (v *Vault) DecString(table, id, col string, blob []byte) (string, error) {
	if len(blob) == 0 {
		return "", nil
	}
	pt, err := v.Dec(table, id, col, blob)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}
