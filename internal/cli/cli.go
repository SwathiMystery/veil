// Package cli implements every veil subcommand of docs/SPEC.md section 10.
//
// Offline commands (init, migrate, backup, restore, dkim keygen, secret
// rotate-service-key, doctor --offline) open the data directory directly
// through internal/store and internal/crypto. serve boots the server. Every other command is an HTTP
// client of the /v1 API with a cli scope bearer token.
//
// Files: cli.go (dispatch, global flags, exit codes), client.go (HTTP
// client, API errors, the 423 prompt and retry), prompt.go (x/term
// password prompt), output.go (tables, key value blocks, --json), offline.go
// (init and the other data directory commands), rotate.go (secret
// rotate-service-key), serve.go (the server),
// cmd_vault.go, cmd_identity.go, cmd_mail.go, cmd_setup.go (the client
// commands by area).
//
// Exit codes: 0 ok, 1 error, 2 usage, 3 vault locked and no TTY to prompt,
// 4 server unreachable.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/SwathiMystery/veil/internal/config"
	"github.com/SwathiMystery/veil/internal/version"
)

// Exit codes of section 10.
const (
	ExitOK          = 0
	ExitError       = 1
	ExitUsage       = 2
	ExitLockedNoTTY = 3
	ExitUnreachable = 4
)

// Run is the entry point cmd/veil calls with everything after the program
// name. main answers a bare "version" itself; every other spelling of
// version and help, the usage text, the global flags and every subcommand
// are handled here. It is a variable so main_test.go can replace it.
var Run = func(args []string) int {
	a := newApp(os.Stdin, os.Stdout, os.Stderr, os.Getenv)
	return a.run(context.Background(), args)
}

// Default server and file names.
const (
	DefaultServer = "http://127.0.0.1:8787"
	TokenFile     = "cli.token"
	ServiceKey    = "service.key"
	DeviceKey     = "device.key"
)

// app carries the streams and the resolved global options of one
// invocation. Tests build one with custom streams and prompts.
type app struct {
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	getenv func(string) string

	// Global options (any position on the command line).
	server     string
	token      string
	dataDir    string
	configPath string
	jsonOut    bool

	// readPassword prompts without echo; readLine prompts with echo. Both
	// are replaced in tests. isTTY reports whether prompting is possible.
	readPassword func(prompt string) ([]byte, error)
	readLine     func(prompt string) (string, error)
	isTTY        func() bool

	// lastBody is the raw body of the last API response, printed by --json.
	lastBody []byte
	client   *Client
	fileCfg  map[string]string
}

func newApp(stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) *app {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	a := &app{stdin: stdin, stdout: stdout, stderr: stderr, getenv: getenv}
	a.readPassword = a.termPassword
	a.readLine = a.termLine
	a.isTTY = a.termIsTTY
	return a
}

// usageError makes run exit with 2.
type usageError struct{ msg string }

func (e *usageError) Error() string { return e.msg }

func usagef(format string, args ...any) error {
	return &usageError{msg: fmt.Sprintf(format, args...)}
}

// errLockedNoTTY is returned when the server answers 423 and there is no
// terminal to ask for the master password (exit 3).
var errLockedNoTTY = errors.New("the vault is locked and there is no terminal to prompt for the master password; run \"veil unlock\" from a terminal or unlock in the web UI")

const usageText = `veil: per-site identities with masked email aliases, passwords and TOTP.

Usage: veil <command> [subcommand] [flags] [args]

Offline (open the data directory directly):
  init        create the data directory, service key, vault and CLI token
  serve       run the server
  migrate     apply pending schema migrations
  backup      copy the database with VACUUM INTO
  restore     put a backup back into the data directory
  dkim        keygen <domain>: create the DKIM signing key of a domain
  secret      rotate-service-key: re-encrypt operational secrets under a new service.key
  doctor      --offline: check the data directory
  version     print the version and commit
  help        print this text

Vault and access:
  unlock, lock, status, passwd, recover, device-key, pair, token, pw

Identities and mail:
  identity, alias, contact, requests, inbox, send, outbox

Setup:
  dest, domain, cloudflare, secret, settings, import, export, doctor

Global flags (any position):
  --server URL   API base URL (default: listen from veil.toml, else ` + DefaultServer + `)
  --token T      bearer token (default: VEIL_TOKEN, else <data>/cli.token)
  --data DIR     data directory (default: VEIL_DATA, data from veil.toml, else ./data,
                 else ~/.veil when it holds a database and ./data does not exist)
  --config F     flat config file (default: VEIL_CONFIG, else ./veil.toml when present)
  --json         print the API response as JSON on ls and show commands

Run "veil <command> -h" for the flags of one command. docs/CLI.md has every
command with examples.
`

// run dispatches args and returns the exit code.
func (a *app) run(ctx context.Context, args []string) int {
	rest, err := a.extractGlobals(args)
	if err != nil {
		return a.fail(err)
	}
	if len(rest) == 0 {
		fmt.Fprint(a.stderr, usageText)
		return ExitUsage
	}
	cmd, rest := rest[0], rest[1:]
	// help and version need no configuration, so a broken or unreadable
	// VEIL_CONFIG cannot hide them.
	switch cmd {
	case "help", "-h", "--help":
		fmt.Fprint(a.stdout, usageText)
		return ExitOK
	case "version", "--version", "-version":
		fmt.Fprintln(a.stdout, "veil "+version.String())
		return ExitOK
	}
	if err := a.loadFileConfig(); err != nil {
		return a.fail(err)
	}
	var code int
	switch cmd {
	case "init":
		err = a.cmdInit(ctx, rest)
	case "serve":
		code, err = a.cmdServe(ctx, rest)
		if err == nil {
			return code
		}
	case "migrate":
		err = a.cmdMigrate(ctx, rest)
	case "backup":
		err = a.cmdBackup(ctx, rest)
	case "restore":
		err = a.cmdRestore(ctx, rest)
	case "dkim":
		err = a.cmdDKIM(ctx, rest)
	case "doctor":
		err = a.cmdDoctor(ctx, rest)
	case "unlock":
		err = a.cmdUnlock(ctx, rest)
	case "lock":
		err = a.cmdLock(ctx, rest)
	case "status":
		err = a.cmdStatus(ctx, rest)
	case "passwd":
		err = a.cmdPasswd(ctx, rest)
	case "recover":
		err = a.cmdRecover(ctx, rest)
	case "device-key":
		err = a.cmdDeviceKey(ctx, rest)
	case "pair":
		err = a.cmdPair(ctx, rest)
	case "token":
		err = a.cmdToken(ctx, rest)
	case "pw":
		err = a.cmdPw(ctx, rest)
	case "identity":
		err = a.cmdIdentity(ctx, rest)
	case "alias":
		err = a.cmdAlias(ctx, rest)
	case "contact":
		err = a.cmdContact(ctx, rest)
	case "requests":
		err = a.cmdRequests(ctx, rest)
	case "inbox":
		err = a.cmdInbox(ctx, rest)
	case "send":
		err = a.cmdSend(ctx, rest)
	case "outbox":
		err = a.cmdOutbox(ctx, rest)
	case "dest":
		err = a.cmdDest(ctx, rest)
	case "domain":
		err = a.cmdDomain(ctx, rest)
	case "cloudflare":
		err = a.cmdCloudflare(ctx, rest)
	case "secret":
		err = a.cmdSecret(ctx, rest)
	case "settings":
		err = a.cmdSettings(ctx, rest)
	case "import":
		err = a.cmdImport(ctx, rest)
	case "export":
		err = a.cmdExport(ctx, rest)
	default:
		return a.fail(usagef("unknown command %q", cmd))
	}
	if err != nil {
		return a.fail(err)
	}
	return ExitOK
}

// fail prints err and maps it to an exit code. flag.ErrHelp means help was
// printed and is a success.
func (a *app) fail(err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return ExitOK
	}
	var ue *usageError
	var ce *ConnError
	switch {
	case errors.As(err, &ue):
		fmt.Fprintln(a.stderr, "veil:", ue.msg)
		fmt.Fprintln(a.stderr, "Run \"veil help\" for usage.")
		return ExitUsage
	case errors.As(err, &ce):
		fmt.Fprintln(a.stderr, "veil:", err.Error())
		return ExitUnreachable
	case errors.Is(err, errLockedNoTTY):
		fmt.Fprintln(a.stderr, "veil:", err.Error())
		return ExitLockedNoTTY
	default:
		fmt.Fprintln(a.stderr, "veil:", err.Error())
		return ExitError
	}
}

// Command returns the command word of args after the global flags of
// extractGlobals are removed (--server, --token, --data, --config, --json
// in any position), or "" when none is present. cmd/veil and tests use it
// to tell which subcommand an argument list names without running it.
func Command(args []string) string {
	a := newApp(nil, io.Discard, io.Discard, nil)
	rest, err := a.extractGlobals(args)
	if err != nil || len(rest) == 0 {
		return ""
	}
	return rest[0]
}

// globalFlags are recognised anywhere on the command line.
var globalFlags = map[string]bool{"server": true, "token": true, "data": true, "config": true, "json": false}

// extractGlobals pulls the global flags out of args (any position, --x v or
// --x=v forms) and returns the rest for the subcommand.
func (a *app) extractGlobals(args []string) ([]string, error) {
	var rest []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			rest = append(rest, arg)
			continue
		}
		name := strings.TrimLeft(arg, "-")
		val, hasVal := "", false
		if eq := strings.IndexByte(name, '='); eq >= 0 {
			name, val, hasVal = name[:eq], name[eq+1:], true
		}
		takesValue, known := globalFlags[name]
		if !known {
			rest = append(rest, arg)
			continue
		}
		if takesValue && !hasVal {
			if i+1 >= len(args) {
				return nil, usagef("flag --%s needs a value", name)
			}
			i++
			val = args[i]
		}
		switch name {
		case "server":
			a.server = val
		case "token":
			a.token = val
		case "data":
			a.dataDir = val
		case "config":
			a.configPath = val
		case "json":
			if hasVal && (val == "false" || val == "0") {
				a.jsonOut = false
			} else {
				a.jsonOut = true
			}
		}
	}
	return rest, nil
}

// loadFileConfig reads the flat config file when one is named or ./veil.toml
// exists, so the CLI can default --server and --data from it.
func (a *app) loadFileConfig() error {
	path := a.configPath
	if path == "" {
		path = a.getenv("VEIL_CONFIG")
	}
	explicit := path != ""
	if path == "" {
		path = config.DefaultConfigFile
	}
	f, err := os.Open(path)
	if err != nil {
		if explicit {
			return fmt.Errorf("config %s: %w", path, err)
		}
		a.fileCfg = map[string]string{}
		return nil
	}
	defer f.Close()
	kv, err := config.ParseFlat(f)
	if err != nil {
		return fmt.Errorf("config %s: %w", path, err)
	}
	a.fileCfg = kv
	return nil
}

// UserDataDir is the per-user data directory the CLI falls back to when
// nothing names one and ./data does not exist: $HOME/.veil, the location
// docs/SETUP_10_MIN.md uses for "veil init".
const UserDataDir = ".veil"

// resolveDataDir applies --data, VEIL_DATA, the file, then ./data. When
// none of the first three is set, ./data does not exist and $HOME/.veil
// holds a database, $HOME/.veil wins, so the commands of the setup guide
// work from any directory after "veil init --data ~/.veil".
func (a *app) resolveDataDir() string {
	switch {
	case a.dataDir != "":
		return a.dataDir
	case a.getenv("VEIL_DATA") != "":
		return a.getenv("VEIL_DATA")
	case a.fileCfg["data"] != "":
		return a.fileCfg["data"]
	}
	def := config.Defaults().DataDir
	if _, err := os.Stat(def); err == nil {
		return def
	}
	if home := a.homeDir(); home != "" {
		user := filepath.Join(home, UserDataDir)
		if _, err := os.Stat(filepath.Join(user, "veil.db")); err == nil {
			return user
		}
	}
	return def
}

// homeDir is $HOME (injectable for tests), else the OS home directory.
func (a *app) homeDir() string {
	if h := a.getenv("HOME"); h != "" {
		return h
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return h
}

// resolveServer applies --server, VEIL_SERVER, then the listen value of the
// config file (a wildcard host becomes 127.0.0.1), then the default.
func (a *app) resolveServer() string {
	s := a.server
	if s == "" {
		s = a.getenv("VEIL_SERVER")
	}
	if s == "" {
		if listen := a.fileCfg["listen"]; listen != "" {
			host, port, ok := strings.Cut(listen, ":")
			if ok {
				if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
					host = "127.0.0.1"
				}
				s = "http://" + host + ":" + port
			}
		}
	}
	if s == "" && a.fileCfg["public_url"] != "" {
		s = a.fileCfg["public_url"]
	}
	if s == "" {
		s = DefaultServer
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	return strings.TrimRight(s, "/")
}

// resolveToken applies --token, VEIL_TOKEN, then <data>/cli.token.
func (a *app) resolveToken() (string, error) {
	if a.token != "" {
		return a.token, nil
	}
	if t := a.getenv("VEIL_TOKEN"); t != "" {
		return t, nil
	}
	path := filepath.Join(a.resolveDataDir(), TokenFile)
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("no token: pass --token, set VEIL_TOKEN, or run \"veil init\" (writes %s)", path)
		}
		return "", fmt.Errorf("read token: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

// api returns the HTTP client for this invocation, built on first use.
// publicOK commands (recover) work without a token.
func (a *app) api(publicOK bool) (*Client, error) {
	if a.client != nil {
		return a.client, nil
	}
	tok, err := a.resolveToken()
	if err != nil && !publicOK {
		return nil, err
	}
	a.client = NewClient(a.resolveServer(), tok)
	a.client.OnLocked = a.unlockInteractive
	a.client.OnResponse = func(body []byte) { a.lastBody = body }
	return a.client, nil
}

// unlockInteractive is the 423 handler: prompt for the master password on a
// TTY, call /v1/vault/unlock, and let the client retry once.
func (a *app) unlockInteractive(ctx context.Context, c *Client) error {
	if !a.isTTY() {
		return errLockedNoTTY
	}
	pw, err := a.readPassword("Vault is locked. Master password: ")
	if err != nil {
		return err
	}
	defer zero(pw)
	_, err = c.do(ctx, "POST", "/v1/vault/unlock", map[string]string{"password": string(pw)}, nil, false)
	return err
}

// newFlags returns a flag set for one subcommand with help going to stderr.
func (a *app) newFlags(name, usage string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	fs.Usage = func() {
		fmt.Fprintln(a.stderr, usage)
		fs.PrintDefaults()
	}
	return fs
}

// parseFlags parses flags that may appear before, between or after the
// positional arguments and returns the positionals in order. Everything
// after "--" is positional.
func parseFlags(fs *flag.FlagSet, args []string) ([]string, error) {
	var tail []string
	for i, s := range args {
		if s == "--" {
			tail = args[i+1:]
			args = args[:i]
			break
		}
	}
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, usagef("%s: %v", fs.Name(), err)
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return append(pos, tail...), nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

// need returns a usage error unless at least n positionals are present.
func need(pos []string, n int, what string) error {
	if len(pos) < n {
		return usagef("%s", what)
	}
	return nil
}

// zero overwrites a secret byte slice.
func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
