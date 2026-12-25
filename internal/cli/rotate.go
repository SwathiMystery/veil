package cli

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/SwathiMystery/veil/internal/crypto"
	"github.com/SwathiMystery/veil/internal/store"
)

// sColumn names one S class column: the table, its primary key column and
// the encrypted column. The AAD of every blob is
// crypto.AAD(table, <primary key>, column), the convention every writer in
// the code base follows (internal/identity/settings.go, internal/backend/
// cloudflare/worker.go, internal/httpapi/domains.go, internal/alias,
// internal/mail/egress/outbox.go and dkim keygen in this package).
type sColumn struct {
	table, idCol, col string
}

// sColumns is every [S] column of docs/SPEC.md section 5.
var sColumns = []sColumn{
	{"secret", "key", "value_senc"},
	{"domain", "id", "worker_secret_senc"},
	{"domain", "id", "dkim_priv_senc"},
	{"alias", "id", "from_name_senc"},
	{"outbox", "id", "raw_senc"},
}

// sRow is one encrypted value found in the database.
type sRow struct {
	col  sColumn
	id   string
	blob []byte
}

// RotatedKeySuffix is appended to the service key path while a rotation is
// in progress: the new key is written there before the database changes
// and renamed over the old file after the transaction commits.
const RotatedKeySuffix = ".new"

// cmdRotateServiceKey is "veil secret rotate-service-key": the A2 control
// of docs/THREAT_MODEL.md. With the server stopped it decrypts every S
// class value with the current service key, re-encrypts it under a fresh
// random key in one transaction and replaces service.key atomically.
//
// Order of operations, so a crash at any point leaves a recoverable state:
//  1. every row must decrypt with the current key (else nothing changes);
//  2. the new key is written to service.key.new (0600);
//  3. one transaction rewrites every row under the new key;
//  4. service.key.new is renamed over service.key.
//
// A later run that finds service.key.new checks which key the rows use: if
// the new one, step 4 is finished for the user; if the old one, the stale
// file is removed and the rotation starts over.
func (a *app) cmdRotateServiceKey(ctx context.Context, args []string) error {
	fs := a.newFlags("secret rotate-service-key", "Usage: veil secret rotate-service-key [--yes] [--data DIR]\n\nStop veil serve first. Re-encrypts every S class value (Cloudflare token, relay\npassword, DKIM private keys, worker secrets, alias From names, queued outbound\nmail) under a new random service key and replaces service.key.")
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usagef("rotate-service-key takes no positional arguments")
	}
	dir := a.resolveDataDir()
	path := a.serviceKeyPath(dir)
	newPath := path + RotatedKeySuffix

	if !*yes {
		if !a.isTTY() {
			return errors.New("rotate-service-key needs a terminal to confirm, or --yes")
		}
		ans, err := a.readLine("Stop veil serve before continuing. Rotate the service key now? [y/N] ")
		if err != nil {
			return err
		}
		if s := strings.ToLower(strings.TrimSpace(ans)); s != "y" && s != "yes" {
			return errors.New("cancelled")
		}
	}

	st, err := store.OpenDir(ctx, dir)
	if err != nil {
		return err
	}
	defer st.Close()
	rows, err := loadSRows(ctx, st.DB)
	if err != nil {
		return err
	}

	// An earlier run may have stopped between the commit and the rename.
	if nb, err := os.ReadFile(newPath); err == nil {
		if len(nb) == crypto.KeySize && decryptsAll(nb, rows) {
			if err := os.Rename(newPath, path); err != nil {
				return fmt.Errorf("finish interrupted rotation: %w", err)
			}
			_ = os.Chmod(path, 0o600)
			fmt.Fprintf(a.stdout, "Finished an interrupted rotation: %s now holds the key the database uses. Run the command again to rotate once more.\n", path)
			return nil
		}
		zero(nb)
		if err := os.Remove(newPath); err != nil {
			return fmt.Errorf("remove stale %s: %w", newPath, err)
		}
		fmt.Fprintf(a.stderr, "Removed %s left by an interrupted rotation that had not reached the database.\n", newPath)
	}

	oldKey, err := a.loadServiceKey(path)
	if err != nil {
		return err
	}
	defer zero(oldKey)

	plain := make([][]byte, len(rows))
	defer func() {
		for _, p := range plain {
			zero(p)
		}
	}()
	for i, r := range rows {
		pt, err := crypto.UnwrapClass(crypto.ClassS, oldKey, r.blob, crypto.AAD(r.col.table, r.id, r.col.col))
		if err != nil {
			return fmt.Errorf("%s %s column %s does not decrypt with the current service key (%w); nothing was changed. Is %s the key this database was written with?", r.col.table, r.id, r.col.col, err, path)
		}
		plain[i] = pt
	}

	newKey, err := crypto.NewKey()
	if err != nil {
		return err
	}
	defer zero(newKey)
	if err := writeFile0600(newPath, newKey); err != nil {
		return fmt.Errorf("write %s: %w", newPath, err)
	}

	counts := map[string]int{}
	err = st.Tx(ctx, func(tx *sql.Tx) error {
		for i, r := range rows {
			blob, err := crypto.WrapClass(crypto.ClassS, newKey, plain[i], crypto.AAD(r.col.table, r.id, r.col.col))
			if err != nil {
				return fmt.Errorf("encrypt %s %s: %w", r.col.table, r.id, err)
			}
			// Table and column names come from the fixed sColumns list.
			q := fmt.Sprintf("UPDATE %s SET %s = ? WHERE %s = ?", r.col.table, r.col.col, r.col.idCol)
			res, err := tx.ExecContext(ctx, q, blob, r.id)
			if err != nil {
				return fmt.Errorf("update %s %s: %w", r.col.table, r.id, err)
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return fmt.Errorf("update %s %s: %d rows affected, want 1", r.col.table, r.id, n)
			}
			counts[r.col.table]++
		}
		return nil
	})
	if err != nil {
		os.Remove(newPath)
		return fmt.Errorf("re-encrypt: %w", err)
	}
	if err := os.Rename(newPath, path); err != nil {
		return fmt.Errorf("the database now uses the key in %s but it could not be moved to %s: %w. Move it there by hand before starting the server", newPath, path, err)
	}
	_ = os.Chmod(path, 0o600)

	fmt.Fprintf(a.stdout, "Service key rotated: %s replaced.\n", path)
	fmt.Fprintf(a.stdout, "Re-encrypted %d value(s): %d secret, %d domain, %d alias, %d outbox.\n",
		len(rows), counts["secret"], counts["domain"], counts["alias"], counts["outbox"])
	if a.getenv("VEIL_SERVICE_KEY") != "" {
		fmt.Fprintf(a.stdout, "VEIL_SERVICE_KEY still holds the old key. Set it to the base64 of the 32 bytes in %s (or unset it) before starting the server.\n", path)
	}
	fmt.Fprintln(a.stdout, "Pending pairing codes and destination verification codes were issued under the old key; request new ones. Copies of the old service.key can no longer read this database.")
	return nil
}

// loadSRows reads every non NULL S class value.
func loadSRows(ctx context.Context, db *sql.DB) ([]sRow, error) {
	var rows []sRow
	for _, c := range sColumns {
		q := fmt.Sprintf("SELECT %s, %s FROM %s WHERE %s IS NOT NULL ORDER BY %s", c.idCol, c.col, c.table, c.col, c.idCol)
		rs, err := db.QueryContext(ctx, q)
		if err != nil {
			return nil, fmt.Errorf("read %s.%s: %w", c.table, c.col, err)
		}
		for rs.Next() {
			var r sRow
			r.col = c
			if err := rs.Scan(&r.id, &r.blob); err != nil {
				rs.Close()
				return nil, fmt.Errorf("read %s.%s: %w", c.table, c.col, err)
			}
			if len(r.blob) == 0 {
				continue
			}
			rows = append(rows, r)
		}
		if err := rs.Err(); err != nil {
			rs.Close()
			return nil, fmt.Errorf("read %s.%s: %w", c.table, c.col, err)
		}
		rs.Close()
	}
	return rows, nil
}

// decryptsAll reports whether key opens every row (vacuously true with no
// rows, in which case either key is as good as the other).
func decryptsAll(key []byte, rows []sRow) bool {
	for _, r := range rows {
		pt, err := crypto.UnwrapClass(crypto.ClassS, key, r.blob, crypto.AAD(r.col.table, r.id, r.col.col))
		if err != nil {
			return false
		}
		zero(pt)
	}
	return true
}
