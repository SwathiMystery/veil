package cli

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SwathiMystery/veil/internal/backend/native"
	"github.com/SwathiMystery/veil/internal/config"
	"github.com/SwathiMystery/veil/internal/crypto"
	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
	"github.com/SwathiMystery/veil/internal/vault"
)

// cmdInit creates the data directory, service.key, the vault row and a cli
// token. The vault row comes from vault.Init, the same function POST
// /v1/setup calls, so both paths write identical rows (plus the token the
// UI would mint afterwards):
//
//	vault (id = 1):
//	  kdf = 'argon2id', kdf_mem_kib, kdf_time, kdf_par   the Argon2id parameters (floor 19456 KiB, t 2)
//	  kdf_salt            16 random bytes
//	  vk_wrapped          crypto.Wrap(KEK, VK, "veil:vault:1:vk:v1"), class V
//	                      KEK = crypto.DeriveKEK(password, kdf_salt, params)
//	  vk_wrapped_recovery crypto.Wrap(crypto.RecoveryKEK(RK), VK, "veil:vault:1:recovery:v1")
//	  vk_wrapped_device   NULL, or with --device-key crypto.Wrap(DK, VK, "veil:vault:1:device:v1")
//	  mailbox_pub         X25519 public key, plaintext
//	  mailbox_priv_enc    crypto.Wrap(VK, priv, "veil:vault:1:mailbox_priv_enc:v1")
//	  created_at = password_changed_at = recovery_rotated_at = now
//	meta: instance_id = ids.New(), created_at = now (INSERT OR IGNORE)
//	api_token: id = ids.New(), name = "cli (veil init)", prefix = 8 base64url chars,
//	  token_hash = sha256(full plaintext token), scope = 'cli', origin = NULL, created_at = now
//	files: service.key (32 bytes, 0600, kept when it already exists),
//	  cli.token (plaintext token, 0600), device.key (32 bytes, 0600, --device-key only)
func (a *app) cmdInit(ctx context.Context, args []string) error {
	fs := a.newFlags("init", "Usage: veil init [--data ./data] [--kdf-mem-kib 65536] [--kdf-time 3] [--recovery-kit out.txt] [--device-key] [--password-file F]")
	memKiB := fs.Uint("kdf-mem-kib", uint(crypto.DefaultParams.MemKiB), "Argon2id memory in KiB (floor 19456)")
	kdfTime := fs.Uint("kdf-time", uint(crypto.DefaultParams.Time), "Argon2id passes (floor 2)")
	kit := fs.String("recovery-kit", "", "also write the recovery key to this text file (mode 0600)")
	deviceKey := fs.Bool("device-key", false, "enable headless unlock: write device.key next to the database")
	pwFile := fs.String("password-file", "", "read the master password from the first line of this file instead of prompting")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usagef("init takes no positional arguments")
	}
	params := crypto.Params{MemKiB: uint32(*memKiB), Time: uint32(*kdfTime), Par: crypto.DefaultParams.Par}
	if err := params.Validate(); err != nil {
		return fmt.Errorf("kdf parameters: %w (floor is 19456 KiB and 2 passes)", err)
	}
	dir := a.resolveDataDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("data dir: %w", err)
	}

	st, err := store.OpenDir(ctx, dir)
	if err != nil {
		return err
	}
	defer st.Close()
	var n int
	if err := st.DB.QueryRowContext(ctx, "SELECT count(*) FROM vault WHERE id = 1").Scan(&n); err != nil {
		return fmt.Errorf("read vault: %w", err)
	}
	if n > 0 {
		return fmt.Errorf("%s already holds an initialized vault; use \"veil passwd\" or \"veil recover\" instead", filepath.Join(dir, store.DBFile))
	}

	var password []byte
	if *pwFile != "" {
		password, err = readPasswordFile(*pwFile)
	} else {
		if !a.isTTY() {
			return errors.New("init needs a terminal to ask for the master password, or --password-file")
		}
		fmt.Fprintln(a.stderr, "Choose the master password. It protects every identity; there is no reset without the recovery key.")
		password, err = a.promptNewPassword("Master password")
	}
	if err != nil {
		return err
	}
	defer zero(password)
	if len(password) < 8 {
		return errors.New("master password must be at least 8 characters")
	}

	sk, created, err := loadOrCreateServiceKey(filepath.Join(dir, ServiceKey))
	if err != nil {
		return err
	}
	defer zero(sk)
	if created {
		fmt.Fprintf(a.stderr, "Wrote %s\n", filepath.Join(dir, ServiceKey))
	} else {
		fmt.Fprintf(a.stderr, "Keeping the existing %s\n", filepath.Join(dir, ServiceKey))
	}

	res, err := createVault(ctx, st, sk, password, params, *deviceKey, dir, newLogger(a.stderr, "warn"))
	if err != nil {
		return err
	}

	plainToken, err := createCLIToken(ctx, st, "cli (veil init)")
	if err != nil {
		return err
	}
	tokenPath := filepath.Join(dir, TokenFile)
	if err := writeFile0600(tokenPath, []byte(plainToken+"\n")); err != nil {
		return fmt.Errorf("write %s: %w", tokenPath, err)
	}

	display := res.recoveryKey
	if *kit != "" {
		kitText := fmt.Sprintf("veil recovery kit\n\ninstance id: %s\ndate:        %s\nrecovery key:\n\n  %s\n\nKeep this file offline. Anyone holding it together with your database can open the vault.\nLosing both your master password and this key means the vault cannot be recovered.\n",
			res.instanceID, time.Now().UTC().Format(time.RFC3339), display)
		if err := writeFile0600(*kit, []byte(kitText)); err != nil {
			return fmt.Errorf("write recovery kit: %w", err)
		}
		fmt.Fprintf(a.stderr, "Wrote recovery kit %s\n", *kit)
	}

	fmt.Fprintf(a.stdout, "Vault created in %s (instance %s)\n", dir, res.instanceID)
	fmt.Fprintf(a.stdout, "CLI token written to %s\n", tokenPath)
	fmt.Fprintln(a.stdout, a.dataDirHint(dir))
	if *deviceKey {
		fmt.Fprintf(a.stdout, "Headless unlock enabled: %s opens the vault at startup. Anyone with that file and the database can read everything.\n", filepath.Join(dir, DeviceKey))
	}
	fmt.Fprintf(a.stdout, "\nRecovery key (shown once, write it down):\n\n  %s\n\n", display)
	fmt.Fprintln(a.stdout, "Losing both your password and this key means the vault cannot be recovered.")
	fmt.Fprintln(a.stdout, "Next: veil serve, then open the web UI, or run veil doctor --offline.")
	return nil
}

// dataDirHint tells the user how later commands find dir: automatically
// for ./data and $HOME/.veil, through --data or VEIL_DATA otherwise.
func (a *app) dataDirHint(dir string) string {
	if dir == config.Defaults().DataDir {
		return "Other veil commands find this directory automatically when run from here; elsewhere pass --data " + dir + " or set VEIL_DATA."
	}
	if home := a.homeDir(); home != "" && filepath.Clean(dir) == filepath.Join(home, UserDataDir) {
		return "Other veil commands find this directory automatically unless ./data exists in the current directory."
	}
	return "Other veil commands do not find this directory on their own: pass --data " + dir + " or export VEIL_DATA=" + dir + " before running them."
}

type vaultResult struct {
	// recoveryKey is the hyphenated display form vault.Init returns.
	recoveryKey string
	instanceID  string
}

// createVault initializes the vault through vault.Init (the code path of
// POST /v1/setup, so both write the same rows), adds the meta rows and,
// with --device-key, enables headless unlock through vault.SetDeviceKey
// (which writes device.key into dir). The vault is locked again before
// returning so no key material outlives the command.
func createVault(ctx context.Context, st *store.Store, sk, password []byte, p crypto.Params, deviceKey bool, dir string, log *slog.Logger) (*vaultResult, error) {
	v, err := vault.New(vault.Options{Store: st, DataDir: dir, ServiceKey: sk, Logger: log})
	if err != nil {
		return nil, err
	}
	defer func() {
		v.Lock()
		v.WaitSweep()
	}()
	display, err := v.Init(ctx, password, p)
	if err != nil {
		return nil, fmt.Errorf("init vault: %w", err)
	}
	now := store.Now()
	instanceID := ids.New()
	err = st.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO meta (key, value) VALUES (?, ?), (?, ?)`,
			model.MetaInstanceID, instanceID, model.MetaCreatedAt, fmt.Sprint(now)); err != nil {
			return fmt.Errorf("insert meta: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := st.DB.QueryRowContext(ctx, "SELECT value FROM meta WHERE key = ?", model.MetaInstanceID).Scan(&instanceID); err != nil {
		return nil, fmt.Errorf("read instance id: %w", err)
	}
	if deviceKey {
		if err := v.SetDeviceKey(ctx, password, true); err != nil {
			return nil, fmt.Errorf("device key: %w", err)
		}
	}
	return &vaultResult{recoveryKey: display, instanceID: instanceID}, nil
}

// createCLIToken mints a veil_<prefix8>_<secret43> token with scope cli and
// stores prefix plus sha256(token), the format of section 4.6.
func createCLIToken(ctx context.Context, st *store.Store, name string) (string, error) {
	raw := make([]byte, 6+32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("token: %w", err)
	}
	prefix := base64.RawURLEncoding.EncodeToString(raw[:6])
	secret := base64.RawURLEncoding.EncodeToString(raw[6:])
	plain := "veil_" + prefix + "_" + secret
	sum := sha256.Sum256([]byte(plain))
	_, err := st.DB.ExecContext(ctx, `INSERT INTO api_token (id, name, prefix, token_hash, scope, origin, created_at, last_used_at, expires_at, revoked_at)
		VALUES (?, ?, ?, ?, 'cli', NULL, ?, NULL, NULL, NULL)`, ids.New(), name, prefix, sum[:], store.Now())
	if err != nil {
		return "", fmt.Errorf("insert token: %w", err)
	}
	return plain, nil
}

// loadOrCreateServiceKey returns the 32 byte service key at path, creating
// it when absent.
func loadOrCreateServiceKey(path string) (key []byte, created bool, err error) {
	b, err := os.ReadFile(path)
	if err == nil {
		if len(b) != crypto.KeySize {
			return nil, false, fmt.Errorf("%s has %d bytes, want %d", path, len(b), crypto.KeySize)
		}
		_ = os.Chmod(path, 0o600)
		return b, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, false, fmt.Errorf("read service key: %w", err)
	}
	key, err = crypto.NewKey()
	if err != nil {
		return nil, false, err
	}
	if err := writeFile0600(path, key); err != nil {
		return nil, false, fmt.Errorf("write service key: %w", err)
	}
	return key, true, nil
}

// serviceKeyPath is the service key file: VEIL_SERVICE_KEY_FILE, then
// service_key_file from the config file, then <data>/service.key (the
// same order "veil serve" uses through internal/config).
func (a *app) serviceKeyPath(dir string) string {
	if p := a.getenv("VEIL_SERVICE_KEY_FILE"); p != "" {
		return p
	}
	if p := a.fileCfg["service_key_file"]; p != "" {
		return p
	}
	return filepath.Join(dir, ServiceKey)
}

// loadServiceKey reads the service key from VEIL_SERVICE_KEY (base64, takes
// precedence) or the file.
func (a *app) loadServiceKey(path string) ([]byte, error) {
	if env := a.getenv("VEIL_SERVICE_KEY"); env != "" {
		b, err := decodeBase64Any(env)
		if err != nil {
			return nil, fmt.Errorf("VEIL_SERVICE_KEY: %w", err)
		}
		if len(b) != crypto.KeySize {
			return nil, fmt.Errorf("VEIL_SERVICE_KEY decodes to %d bytes, want %d", len(b), crypto.KeySize)
		}
		return b, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%s not found; run \"veil init\" first or set VEIL_SERVICE_KEY", path)
		}
		return nil, fmt.Errorf("read service key: %w", err)
	}
	if len(b) != crypto.KeySize {
		return nil, fmt.Errorf("%s has %d bytes, want %d", path, len(b), crypto.KeySize)
	}
	return b, nil
}

func decodeBase64Any(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("not base64")
}

// writeFile0600 writes data atomically with mode 0600.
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

// cmdMigrate opens the database, which applies pending migrations, and
// prints the schema version.
func (a *app) cmdMigrate(ctx context.Context, args []string) error {
	fs := a.newFlags("migrate", "Usage: veil migrate [--data DIR]")
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}
	dir := a.resolveDataDir()
	dbPath := filepath.Join(dir, store.DBFile)
	if _, err := os.Stat(dbPath); err != nil {
		return fmt.Errorf("%s: %w (run \"veil init\" first)", dbPath, err)
	}
	st, err := store.OpenDir(ctx, dir)
	if err != nil {
		return err
	}
	defer st.Close()
	v, err := st.Version(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "%s is at schema version %d\n", dbPath, v)
	return nil
}

// cmdBackup copies the database with VACUUM INTO. The copy holds the vault
// and every encrypted row; service.key is copied beside it only on request
// because the two together expose the S class credentials.
func (a *app) cmdBackup(ctx context.Context, args []string) error {
	fs := a.newFlags("backup", "Usage: veil backup <file> [--with-service-key] [--data DIR]")
	withKey := fs.Bool("with-service-key", false, "also copy service.key to <file>.service.key")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 1, "backup needs the destination file"); err != nil {
		return err
	}
	dest := pos[0]
	dir := a.resolveDataDir()
	dbPath := filepath.Join(dir, store.DBFile)
	if _, err := os.Stat(dbPath); err != nil {
		return fmt.Errorf("%s: %w (nothing to back up; pass --data or set VEIL_DATA)", dbPath, err)
	}
	st, err := store.OpenDir(ctx, dir)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.Backup(ctx, dest); err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "Wrote %s\n", dest)
	if *withKey {
		sk, err := os.ReadFile(filepath.Join(dir, ServiceKey))
		if err != nil {
			return fmt.Errorf("read service key: %w", err)
		}
		if err := writeFile0600(dest+".service.key", sk); err != nil {
			return fmt.Errorf("write service key copy: %w", err)
		}
		fmt.Fprintf(a.stdout, "Wrote %s.service.key (keep it apart from the database)\n", dest)
	} else {
		fmt.Fprintln(a.stdout, "service.key was not copied; without it a restore cannot read Cloudflare tokens, relay passwords or DKIM keys. Back it up separately or pass --with-service-key.")
	}
	return nil
}

// cmdRestore copies a backup into the data directory. The server must be
// stopped; an existing database is refused unless --force.
func (a *app) cmdRestore(ctx context.Context, args []string) error {
	fs := a.newFlags("restore", "Usage: veil restore <file> [--data DIR] [--force]")
	force := fs.Bool("force", false, "replace an existing database")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 1, "restore needs the backup file"); err != nil {
		return err
	}
	src := pos[0]
	dir := a.resolveDataDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("data dir: %w", err)
	}
	dbPath := filepath.Join(dir, store.DBFile)
	if _, err := os.Stat(dbPath); err == nil && !*force {
		return fmt.Errorf("%s exists; stop the server and pass --force to replace it", dbPath)
	}
	if err := copyFile(src, dbPath); err != nil {
		return fmt.Errorf("copy database: %w", err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		_ = os.Remove(dbPath + suffix)
	}
	skPath := filepath.Join(dir, ServiceKey)
	if _, err := os.Stat(skPath); errors.Is(err, os.ErrNotExist) {
		if sk, err := os.ReadFile(src + ".service.key"); err == nil {
			if err := writeFile0600(skPath, sk); err != nil {
				return fmt.Errorf("write service key: %w", err)
			}
			fmt.Fprintf(a.stdout, "Restored %s\n", skPath)
		} else {
			fmt.Fprintf(a.stderr, "Note: %s is missing; put the original service.key back or S class secrets stay unreadable.\n", skPath)
		}
	}
	st, err := store.OpenDir(ctx, dir)
	if err != nil {
		return fmt.Errorf("restored database does not open: %w", err)
	}
	v, verr := st.Version(ctx)
	st.Close()
	if verr != nil {
		return verr
	}
	fmt.Fprintf(a.stdout, "Restored %s (schema version %d)\n", dbPath, v)
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// cmdDKIM handles "dkim keygen <domain>": generate an RSA-2048 key for a
// domain already in the table, store the private key S class under
// "veil:domain:<id>:dkim_priv_senc:v1" and print the TXT record. Rotation
// is not in this release (SCOPE_R1.md).
func (a *app) cmdDKIM(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usagef("dkim needs a subcommand: keygen <domain>")
	}
	switch args[0] {
	case "keygen":
	case "rotate":
		return errors.New("dkim rotate is not available in this release; keygen creates the first key")
	default:
		return usagef("unknown dkim subcommand %q", args[0])
	}
	fs := a.newFlags("dkim keygen", "Usage: veil dkim keygen <domain> [--selector veil1] [--force] [--data DIR]")
	selector := fs.String("selector", native.DefaultSelector, "DKIM selector")
	force := fs.Bool("force", false, "replace an existing key (mail signed with the old key stops verifying)")
	pos, err := parseFlags(fs, args[1:])
	if err != nil {
		return err
	}
	if err := need(pos, 1, "dkim keygen needs the domain name"); err != nil {
		return err
	}
	name := strings.ToLower(strings.TrimSuffix(pos[0], "."))
	dir := a.resolveDataDir()
	sk, err := a.loadServiceKey(a.serviceKeyPath(dir))
	if err != nil {
		return err
	}
	defer zero(sk)
	st, err := store.OpenDir(ctx, dir)
	if err != nil {
		return err
	}
	defer st.Close()
	dom, err := store.GetDomainByName(ctx, st.DB, name)
	if err != nil {
		if store.IsNoRows(err) {
			return fmt.Errorf("domain %s is not configured; add it first with \"veil domain add\" or in the web UI", name)
		}
		return err
	}
	if len(dom.DKIMPrivSenc) > 0 && !*force {
		return fmt.Errorf("domain %s already has a DKIM key (selector %s); pass --force to replace it", name, dom.DKIMSelector)
	}
	key, err := native.GenerateDKIM(*selector)
	if err != nil {
		return err
	}
	senc, err := crypto.WrapClass(crypto.ClassS, sk, key.PrivateDER, crypto.AAD("domain", dom.ID, "dkim_priv_senc"))
	if err != nil {
		return fmt.Errorf("encrypt key: %w", err)
	}
	if err := store.SetDomainDKIM(ctx, st.DB, dom.ID, key.Selector, senc, key.PublicTXT); err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "DKIM key created for %s (selector %s). Publish this TXT record:\n\n", name, key.Selector)
	fmt.Fprintf(a.stdout, "  %s  IN TXT  \"%s\"\n\n", key.RecordName(name), key.PublicTXT)
	fmt.Fprintln(a.stdout, "Restart veil serve or wait for the next DNS check for the key to be picked up.")
	return nil
}

// cmdDoctor runs the offline checks on the data directory, or GET
// /v1/doctor against the server. Any failed check makes the exit code 1.
func (a *app) cmdDoctor(ctx context.Context, args []string) error {
	fs := a.newFlags("doctor", "Usage: veil doctor [--offline] [--rss] [--data DIR]")
	offline := fs.Bool("offline", false, "check the data directory without a running server")
	rss := fs.Bool("rss", false, "print only the resident memory of the running server (the footprint gate figure)")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usagef("doctor takes no positional arguments")
	}
	if *offline && *rss {
		return usagef("doctor: --rss needs the running server, drop --offline")
	}
	if *offline {
		return a.doctorOffline(ctx)
	}
	return a.doctorOnline(ctx, *rss)
}

type check struct {
	name   string
	ok     bool
	detail string
}

func (a *app) doctorOffline(ctx context.Context) error {
	dir := a.resolveDataDir()
	var checks []check
	add := func(name string, ok bool, detail string) { checks = append(checks, check{name, ok, detail}) }

	info, err := os.Stat(dir)
	switch {
	case err != nil:
		add("data dir", false, fmt.Sprintf("%s: %v", dir, err))
	case !info.IsDir():
		add("data dir", false, dir+" is not a directory")
	default:
		perm := info.Mode().Perm()
		add("data dir", perm&0o077 == 0, fmt.Sprintf("%s mode %04o", dir, perm))
	}

	dbPath := filepath.Join(dir, store.DBFile)
	if fi, err := os.Stat(dbPath); err != nil {
		add("database", false, fmt.Sprintf("%s missing (run veil init)", dbPath))
	} else {
		add("database file", fi.Mode().Perm()&0o077 == 0, fmt.Sprintf("%s mode %04o, %d bytes", dbPath, fi.Mode().Perm(), fi.Size()))
		st, err := store.OpenDir(ctx, dir)
		if err != nil {
			add("database opens", false, err.Error())
		} else {
			v, verr := st.Version(ctx)
			add("database opens", verr == nil, fmt.Sprintf("schema version %d", v))
			var n int
			if err := st.DB.QueryRowContext(ctx, "SELECT count(*) FROM vault WHERE id = 1").Scan(&n); err != nil {
				add("vault initialized", false, err.Error())
			} else {
				add("vault initialized", n == 1, map[bool]string{true: "vault row present", false: "no vault row; run veil init or finish setup in the web UI"}[n == 1])
			}
			var dev int
			_ = st.DB.QueryRowContext(ctx, "SELECT count(*) FROM vault WHERE id = 1 AND vk_wrapped_device IS NOT NULL").Scan(&dev)
			_, devFileErr := os.Stat(filepath.Join(dir, DeviceKey))
			devFile := devFileErr == nil
			switch {
			case dev == 1 && devFile:
				add("device key", true, "headless unlock enabled (device.key present)")
			case dev == 0 && !devFile:
				add("device key", true, "headless unlock disabled")
			case dev == 1 && !devFile:
				add("device key", false, "vault expects device.key but the file is missing; run veil device-key disable or restore the file")
			default:
				add("device key", false, "device.key present but the vault has no device wrap; delete the file")
			}
			var tokens int
			_ = st.DB.QueryRowContext(ctx, "SELECT count(*) FROM api_token WHERE scope = 'cli' AND revoked_at IS NULL").Scan(&tokens)
			add("cli tokens", tokens > 0, fmt.Sprintf("%d active cli token(s)", tokens))
			var pending int
			_ = st.DB.QueryRowContext(ctx, "SELECT count(*) FROM outbox WHERE status IN ('queued','sending')").Scan(&pending)
			add("outbox backlog", pending < 100, fmt.Sprintf("%d queued", pending))
			st.Close()
		}
	}

	skPath := a.serviceKeyPath(dir)
	if a.getenv("VEIL_SERVICE_KEY") != "" {
		b, err := decodeBase64Any(a.getenv("VEIL_SERVICE_KEY"))
		add("service key", err == nil && len(b) == crypto.KeySize, "from VEIL_SERVICE_KEY")
	} else if fi, err := os.Stat(skPath); err != nil {
		add("service key", false, skPath+" missing")
	} else {
		add("service key", fi.Size() == crypto.KeySize && fi.Mode().Perm()&0o077 == 0, fmt.Sprintf("%s mode %04o, %d bytes", skPath, fi.Mode().Perm(), fi.Size()))
	}
	if _, err := os.Stat(skPath + RotatedKeySuffix); err == nil {
		add("service key rotation", false, skPath+RotatedKeySuffix+" exists: a rotation was interrupted; run veil secret rotate-service-key to finish it")
	}

	tokPath := filepath.Join(dir, TokenFile)
	if fi, err := os.Stat(tokPath); err != nil {
		add("cli.token", false, tokPath+" missing (pass --token to online commands)")
	} else {
		add("cli.token", fi.Mode().Perm()&0o077 == 0, fmt.Sprintf("%s mode %04o", tokPath, fi.Mode().Perm()))
	}

	return a.printChecks(checks)
}

func (a *app) doctorOnline(ctx context.Context, rssOnly bool) error {
	c, err := a.api(false)
	if err != nil {
		return err
	}
	var items []obj
	var rawItems []any
	if _, err := c.Do(ctx, "GET", "/v1/doctor", nil, &rawItems); err != nil {
		return err
	}
	for _, it := range rawItems {
		items = append(items, asObj(it))
	}
	if rssOnly {
		// One line for scripts: the detail of the rss row, exit 1 when the
		// server is over its gate or does not report the row.
		for _, it := range items {
			if it.str("check") != "rss" {
				continue
			}
			if a.jsonOut {
				return a.printJSON()
			}
			fmt.Fprintln(a.stdout, it.str("detail"))
			if !it.boolean("ok") {
				return errors.New("resident memory is over the gate")
			}
			return nil
		}
		return errors.New("the server reported no rss check; it predates veil doctor --rss")
	}
	if a.jsonOut {
		return a.printJSON()
	}
	var checks []check
	for _, it := range items {
		checks = append(checks, check{it.str("check"), it.boolean("ok"), it.str("detail")})
	}
	return a.printChecks(checks)
}

func (a *app) printChecks(checks []check) error {
	rows := make([][]string, 0, len(checks))
	failed := 0
	for _, c := range checks {
		mark := "ok"
		if !c.ok {
			mark = "FAIL"
			failed++
		}
		rows = append(rows, []string{mark, c.name, c.detail})
	}
	table(a.stdout, []string{"RESULT", "CHECK", "DETAIL"}, rows)
	if failed > 0 {
		return fmt.Errorf("%d check(s) failed", failed)
	}
	return nil
}
