package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func openTemp(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	s, err := Open(context.Background(), filepath.Join(dir, "sub", DBFile))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestOpenAndMigrate(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	info, err := os.Stat(s.Path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("db mode = %o", info.Mode().Perm())
	}
	v, err := s.Version(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ms, _ := Migrations()
	if len(ms) == 0 || v != ms[len(ms)-1].Version {
		t.Fatalf("user_version = %d, migrations = %d", v, len(ms))
	}
	// Every table of section 5 exists.
	want := []string{"meta", "vault", "setting", "secret", "session", "api_token", "pairing_code",
		"identity", "custom_field", "domain", "destination", "alias", "burned_address", "contact",
		"message", "message_blob", "outbox", "job", "ingress_dedupe", "rate_counter", "import_upload", "audit_log"}
	for _, tbl := range want {
		var n int
		if err := s.DB.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?", tbl).Scan(&n); err != nil || n != 1 {
			t.Errorf("table %s missing (%v)", tbl, err)
		}
	}
	for _, idx := range []string{"alias_domain_local", "alias_identity", "identity_default", "identity_deleted",
		"message_alias_time", "message_status", "message_time", "outbox_due", "job_due"} {
		var n int
		if err := s.DB.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE type='index' AND name=?", idx).Scan(&n); err != nil || n != 1 {
			t.Errorf("index %s missing (%v)", idx, err)
		}
	}
	// Re-running Migrate is a no-op.
	n, err := s.Migrate(ctx)
	if err != nil || n != 0 {
		t.Fatalf("second migrate applied %d, err %v", n, err)
	}
	// Reopen keeps the version.
	s.Close()
	s2, err := Open(ctx, s.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if v2, _ := s2.Version(ctx); v2 != v {
		t.Fatalf("version after reopen = %d", v2)
	}
}

// TestMigrateConcurrentOpeners covers two processes opening one fresh
// database: both read user_version 0, one applies the schema, the other must
// notice inside its write transaction and skip instead of failing on
// "table already exists".
func TestMigrateConcurrentOpeners(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	ms, err := Migrations()
	if err != nil {
		t.Fatal(err)
	}
	// A second pool on the same file, as a second process would have, that
	// read version 0 before the first finished migrating.
	db2, err := sql.Open("sqlite", DSN(s.Path))
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	s2 := &Store{DB: db2, Path: s.Path}
	n, err := s2.applyFrom(ctx, ms, 0)
	if err != nil {
		t.Fatalf("stale migrate: %v", err)
	}
	if n != 0 {
		t.Fatalf("stale migrate applied %d, want 0", n)
	}
	if v, _ := s2.Version(ctx); v != ms[len(ms)-1].Version {
		t.Fatalf("user_version = %d", v)
	}

	// The live race: pool A holds the write lock while pool B starts
	// Migrate on a fresh file, then A applies everything and commits.
	dir := t.TempDir()
	path := filepath.Join(dir, DBFile)
	dbA, err := sql.Open("sqlite", DSN(path))
	if err != nil {
		t.Fatal(err)
	}
	defer dbA.Close()
	dbB, err := sql.Open("sqlite", DSN(path))
	if err != nil {
		t.Fatal(err)
	}
	defer dbB.Close()
	sA, sB := &Store{DB: dbA, Path: path}, &Store{DB: dbB, Path: path}
	txA, err := dbA.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := sB.Migrate(ctx)
		done <- err
	}()
	// Let B read user_version (0) and block on the write lock, then apply
	// through A's transaction.
	time.Sleep(200 * time.Millisecond)
	for _, m := range ms {
		if _, err := txA.ExecContext(ctx, m.SQL); err != nil {
			t.Fatal(err)
		}
		if _, err := txA.ExecContext(ctx, "PRAGMA user_version = "+strconv.Itoa(m.Version)); err != nil {
			t.Fatal(err)
		}
	}
	if err := txA.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("B migrate after A: %v", err)
	}
	if v, _ := sA.Version(ctx); v != ms[len(ms)-1].Version {
		t.Fatalf("final user_version = %d", v)
	}
}

func TestPragmasAndConstraints(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	var sd, fk, bt int
	s.DB.QueryRowContext(ctx, "PRAGMA secure_delete").Scan(&sd)
	s.DB.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk)
	s.DB.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&bt)
	if sd != 1 || fk != 1 || bt != 5000 {
		t.Fatalf("pragmas secure_delete=%d foreign_keys=%d busy_timeout=%d", sd, fk, bt)
	}
	// Foreign keys are enforced: an alias without its identity is refused.
	_, err := s.DB.ExecContext(ctx, `INSERT INTO domain(id,name,reply_domain,backend,created_at) VALUES('d1','example.com','example.com','native_smtp',1)`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.DB.ExecContext(ctx, `INSERT INTO destination(id,kind,address,created_at) VALUES('x1','email','me@example.net',1)`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.DB.ExecContext(ctx, `INSERT INTO alias(id,identity_id,domain_id,local_part,address,format,destination_id,created_at,updated_at)
		VALUES('a1','missing','d1','foo','foo@example.com','words','x1',1,1)`)
	if !IsConstraint(err) {
		t.Fatalf("expected FK violation, got %v", err)
	}
	// CHECK constraints hold.
	_, err = s.DB.ExecContext(ctx, `INSERT INTO domain(id,name,reply_domain,backend,created_at) VALUES('d2','b.com','b.com','bogus',1)`)
	if !IsConstraint(err) {
		t.Fatalf("expected CHECK violation, got %v", err)
	}
	// UNIQUE is reported by IsUnique.
	_, err = s.DB.ExecContext(ctx, `INSERT INTO domain(id,name,reply_domain,backend,created_at) VALUES('d3','example.com','example.com','native_smtp',1)`)
	if !IsUnique(err) || !IsConstraint(err) {
		t.Fatalf("expected UNIQUE violation, got %v", err)
	}
	// vault id must be 1.
	_, err = s.DB.ExecContext(ctx, `INSERT INTO vault(id,kdf_mem_kib,kdf_time,kdf_par,kdf_salt,vk_wrapped,vk_wrapped_recovery,mailbox_pub,mailbox_priv_enc,created_at,password_changed_at,recovery_rotated_at)
		VALUES(2,1,1,1,x'00',x'00',x'00',x'00',x'00',1,1,1)`)
	if !IsConstraint(err) {
		t.Fatalf("vault id check: %v", err)
	}
	if IsConstraint(nil) || IsUnique(nil) || IsConstraint(sql.ErrNoRows) {
		t.Fatal("nil or ErrNoRows reported as constraint")
	}
}

func TestTxHelpers(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	err := s.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO meta(key,value) VALUES('instance_id','abc')")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	// A failing fn rolls back.
	sentinel := sql.ErrConnDone
	err = s.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO meta(key,value) VALUES('created_at','1')"); err != nil {
			return err
		}
		return sentinel
	})
	if err != sentinel {
		t.Fatalf("Tx returned %v", err)
	}
	var n int
	if err := s.DB.QueryRowContext(ctx, "SELECT count(*) FROM meta").Scan(&n); err != nil || n != 1 {
		t.Fatalf("rows after rollback = %d (%v)", n, err)
	}
	// ReadTx sees committed data.
	err = s.ReadTx(ctx, func(tx *sql.Tx) error {
		var v string
		if err := tx.QueryRowContext(ctx, "SELECT value FROM meta WHERE key='instance_id'").Scan(&v); err != nil {
			return err
		}
		if v != "abc" {
			t.Errorf("value = %q", v)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Null helpers.
	if NullString("") != nil || NullString("x") != "x" || NullInt(0) != nil || NullInt(5) != int64(5) || NullBytes(nil) != nil {
		t.Fatal("null helpers")
	}
	if Bool(true) != 1 || Bool(false) != 0 {
		t.Fatal("Bool")
	}
	if Str(sql.NullString{}) != "" || Str(sql.NullString{String: "a", Valid: true}) != "a" || Int(sql.NullInt64{Int64: 3, Valid: true}) != 3 || Int(sql.NullInt64{}) != 0 {
		t.Fatal("scan helpers")
	}
	// Backup produces a readable copy.
	dest := filepath.Join(t.TempDir(), "backup.db")
	if err := s.Backup(ctx, dest); err != nil {
		t.Fatal(err)
	}
	b, err := Open(ctx, dest)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := b.DB.QueryRowContext(ctx, "SELECT count(*) FROM meta").Scan(&n); err != nil || n != 1 {
		t.Fatalf("backup rows = %d (%v)", n, err)
	}
}

func TestConcurrentWriters(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	done := make(chan error, 16)
	for i := 0; i < 16; i++ {
		go func(i int) {
			done <- s.Tx(ctx, func(tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, "INSERT INTO rate_counter(key,window_start,count) VALUES('k',?,1)", i)
				return err
			})
		}(i)
	}
	for i := 0; i < 16; i++ {
		if err := <-done; err != nil {
			t.Fatalf("writer: %v", err)
		}
	}
	var n int
	s.DB.QueryRowContext(ctx, "SELECT count(*) FROM rate_counter").Scan(&n)
	if n != 16 {
		t.Fatalf("rows = %d", n)
	}
}
