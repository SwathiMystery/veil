package vault

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/SwathiMystery/veil/internal/crypto"
)

// sweepTarget is one [V/M] column the sweep upgrades to V after unlock.
// message and message_blob rows stay M forever (section 4.2).
type sweepTarget struct {
	table string
	col   string
}

var sweepTargets = []sweepTarget{
	{"identity", "label_enc"},
	{"identity", "sites_enc"},
	{"contact", "name_enc"},
}

// startSweep runs the M to V sweep in a background goroutine. WaitSweep
// blocks until it is done.
func (v *Vault) startSweep() {
	if v.opts.Store == nil {
		return
	}
	v.sweepWG.Add(1)
	go func() {
		defer v.sweepWG.Done()
		n, err := v.Sweep(context.Background())
		if err != nil && !errors.Is(err, ErrLocked) {
			v.log.Warn("vault: sweep failed", "err", err)
		}
		if n > 0 {
			v.log.Info("vault: sweep re-encrypted rows", "rows", n)
		}
	}()
}

// Sweep re-encrypts every M class value in identity.label_enc,
// identity.sites_enc and contact.name_enc to V under RecordKey. It is run
// after every unlock and may be called again at any time; it returns the
// number of values rewritten. It stops with ErrLocked when the vault locks
// mid-way; rows are rewritten one at a time in their own transaction, each
// compared against the blob read, so a concurrent writer is never clobbered.
func (v *Vault) Sweep(ctx context.Context) (int, error) {
	if v.opts.Store == nil {
		return 0, nil
	}
	total := 0
	for _, t := range sweepTargets {
		n, err := v.sweepColumn(ctx, t)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func (v *Vault) sweepColumn(ctx context.Context, t sweepTarget) (int, error) {
	// substr on a BLOB is bytewise in SQLite; X'02' is the M class byte.
	q := fmt.Sprintf("SELECT id, %s FROM %s WHERE %s IS NOT NULL AND substr(%s, 1, 1) = X'02'", t.col, t.table, t.col, t.col)
	rows, err := v.opts.Store.DB.QueryContext(ctx, q)
	if err != nil {
		return 0, fmt.Errorf("vault: sweep %s.%s: %w", t.table, t.col, err)
	}
	type row struct {
		id   string
		blob []byte
	}
	var pending []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.blob); err != nil {
			rows.Close()
			return 0, fmt.Errorf("vault: sweep scan: %w", err)
		}
		pending = append(pending, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("vault: sweep rows: %w", err)
	}
	n := 0
	for _, r := range pending {
		if v.Locked() {
			return n, ErrLocked
		}
		pt, err := v.Dec(t.table, r.id, t.col, r.blob)
		if err != nil {
			if errors.Is(err, ErrLocked) {
				return n, err
			}
			continue // tampered rows are logged by Dec and left alone
		}
		v.mu.RLock()
		if v.locked {
			v.mu.RUnlock()
			crypto.Zero(pt)
			return n, ErrLocked
		}
		blob, err := crypto.WrapClass(crypto.ClassV, v.recordKey, pt, crypto.AAD(t.table, r.id, t.col))
		v.mu.RUnlock()
		crypto.Zero(pt)
		if err != nil {
			return n, fmt.Errorf("vault: sweep wrap: %w", err)
		}
		upd := fmt.Sprintf("UPDATE %s SET %s = ? WHERE id = ? AND %s = ?", t.table, t.col, t.col)
		err = v.opts.Store.Tx(ctx, func(tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, upd, blob, r.id, r.blob)
			if err != nil {
				return err
			}
			if k, _ := res.RowsAffected(); k == 1 {
				n++
			}
			return nil
		})
		if err != nil {
			return n, fmt.Errorf("vault: sweep update %s %s: %w", t.table, r.id, err)
		}
	}
	return n, nil
}
