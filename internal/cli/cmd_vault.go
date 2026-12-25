package cli

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// cmdUnlock prompts for the master password and calls POST /v1/vault/unlock.
func (a *app) cmdUnlock(ctx context.Context, args []string) error {
	fs := a.newFlags("unlock", "Usage: veil unlock")
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}
	c, err := a.api(false)
	if err != nil {
		return err
	}
	st := obj{}
	if _, err := c.Do(ctx, "GET", "/v1/vault/status", nil, &st); err != nil {
		return err
	}
	if _, ok := st["locked"]; ok && !st.boolean("locked") {
		fmt.Fprintln(a.stdout, "The vault is already unlocked.")
		return nil
	}
	if !a.isTTY() {
		return errLockedNoTTY
	}
	pw, err := a.readPassword("Master password: ")
	if err != nil {
		return err
	}
	defer zero(pw)
	if _, err := c.do(ctx, "POST", "/v1/vault/unlock", map[string]string{"password": string(pw)}, nil, false); err != nil {
		return err
	}
	fmt.Fprintln(a.stdout, "Unlocked.")
	return nil
}

// cmdLock calls POST /v1/vault/lock.
func (a *app) cmdLock(ctx context.Context, args []string) error {
	fs := a.newFlags("lock", "Usage: veil lock")
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}
	c, err := a.api(false)
	if err != nil {
		return err
	}
	if _, err := c.do(ctx, "POST", "/v1/vault/lock", nil, nil, false); err != nil {
		return err
	}
	fmt.Fprintln(a.stdout, "Locked.")
	return nil
}

// cmdStatus prints the vault status and the session facts.
func (a *app) cmdStatus(ctx context.Context, args []string) error {
	fs := a.newFlags("status", "Usage: veil status [--json]")
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}
	c, err := a.api(false)
	if err != nil {
		return err
	}
	st := obj{}
	if _, err := c.do(ctx, "GET", "/v1/vault/status", nil, &st, false); err != nil {
		return err
	}
	statusBody := a.lastBody
	sess := obj{}
	if _, err := c.do(ctx, "GET", "/v1/auth/session", nil, &sess, false); err != nil {
		return err
	}
	if a.jsonOut {
		a.lastBody = []byte(`{"status":` + strings.TrimSpace(string(statusBody)) + `,"session":` + strings.TrimSpace(string(a.lastBody)) + `}`)
		return a.printJSON()
	}
	locked := "unlocked"
	if st.boolean("locked") {
		locked = "locked"
	}
	if !st.boolean("initialized") {
		locked = "not initialized"
	}
	idle := "never"
	if n := sess.num("idle_lock_seconds"); n > 0 {
		idle = (time.Duration(n) * time.Second).String()
	}
	kv(a.stdout, [][2]string{
		{"server", c.Base},
		{"version", sess.str("version")},
		{"instance", sess.str("instance_id")},
		{"vault", locked},
		{"unlocked since", st.when("unlocked_since")},
		{"locks at", st.when("lock_at")},
		{"idle lock", idle},
		{"device key", st.yesno("device_key")},
		{"token scope", sess.str("scope")},
		{"public url", sess.str("public_url")},
	}, true)
	return nil
}

// cmdPasswd changes the master password through POST /v1/vault/password.
func (a *app) cmdPasswd(ctx context.Context, args []string) error {
	fs := a.newFlags("passwd", "Usage: veil passwd [--kdf-mem-kib N] [--kdf-time N]")
	memKiB := fs.Uint("kdf-mem-kib", 0, "new Argon2id memory in KiB (0 keeps the current value)")
	kdfTime := fs.Uint("kdf-time", 0, "new Argon2id passes (0 keeps the current value)")
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}
	if !a.isTTY() {
		return errors.New("passwd needs a terminal")
	}
	c, err := a.api(false)
	if err != nil {
		return err
	}
	cur, err := a.readPassword("Current master password: ")
	if err != nil {
		return err
	}
	defer zero(cur)
	next, err := a.promptNewPassword("New master password")
	if err != nil {
		return err
	}
	defer zero(next)
	body := map[string]any{"current_password": string(cur), "new_password": string(next)}
	if *memKiB > 0 || *kdfTime > 0 {
		kdf := map[string]any{}
		if *memKiB > 0 {
			kdf["mem_kib"] = *memKiB
		}
		if *kdfTime > 0 {
			kdf["time"] = *kdfTime
		}
		body["kdf"] = kdf
	}
	if _, err := c.Do(ctx, "POST", "/v1/vault/password", body, nil); err != nil {
		return err
	}
	fmt.Fprintln(a.stdout, "Master password changed. Other sessions may need to log in again.")
	return nil
}

// cmdRecover sets a new password from the recovery key (public route) and
// prints the new recovery key once.
func (a *app) cmdRecover(ctx context.Context, args []string) error {
	fs := a.newFlags("recover", "Usage: veil recover")
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}
	if !a.isTTY() {
		return errors.New("recover needs a terminal")
	}
	c, err := a.api(true)
	if err != nil {
		return err
	}
	key, err := a.readLine("Recovery key (spaces and hyphens are fine): ")
	if err != nil {
		return err
	}
	key = strings.TrimSpace(key)
	if key == "" {
		return errors.New("no recovery key entered")
	}
	next, err := a.promptNewPassword("New master password")
	if err != nil {
		return err
	}
	defer zero(next)
	out := obj{}
	if _, err := c.do(ctx, "POST", "/v1/vault/recover", map[string]string{"recovery_key": key, "new_password": string(next)}, &out, false); err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "Password set. New recovery key (the old one is void):\n\n  %s\n\nLosing both your password and this key means the vault cannot be recovered.\n", out.str("recovery_key"))
	return nil
}

// cmdDeviceKey enables or disables headless unlock.
func (a *app) cmdDeviceKey(ctx context.Context, args []string) error {
	fs := a.newFlags("device-key", "Usage: veil device-key enable|disable")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || (pos[0] != "enable" && pos[0] != "disable") {
		return usagef("device-key needs enable or disable")
	}
	enable := pos[0] == "enable"
	if !a.isTTY() {
		return errors.New("device-key needs a terminal to confirm the master password")
	}
	c, err := a.api(false)
	if err != nil {
		return err
	}
	if enable {
		fmt.Fprintln(a.stderr, "Headless unlock stores a key file next to the database. Anyone with both files can read the whole vault; it is the same as leaving the vault unlocked on this machine.")
	}
	pw, err := a.readPassword("Master password: ")
	if err != nil {
		return err
	}
	defer zero(pw)
	if _, err := c.Do(ctx, "POST", "/v1/vault/device-key", map[string]any{"password": string(pw), "enable": enable}, nil); err != nil {
		return err
	}
	if enable {
		fmt.Fprintln(a.stdout, "Device key enabled. The server unlocks the vault at startup from now on.")
	} else {
		fmt.Fprintln(a.stdout, "Device key disabled and the file removed.")
	}
	return nil
}

// cmdPair asks the server for an extension pairing code.
func (a *app) cmdPair(ctx context.Context, args []string) error {
	fs := a.newFlags("pair", "Usage: veil pair [--name browser]")
	name := fs.String("name", "", "name hint for the token the browser will receive")
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}
	c, err := a.api(false)
	if err != nil {
		return err
	}
	body := map[string]any{}
	if *name != "" {
		body["name"] = *name
	}
	out := obj{}
	if _, err := c.Do(ctx, "POST", "/v1/pairing", body, &out); err != nil {
		return err
	}
	if a.jsonOut {
		return a.printJSON()
	}
	fmt.Fprintf(a.stdout, "Pairing code: %s\n", out.str("code"))
	fmt.Fprintf(a.stdout, "Enter it on the extension's options page (right click the veil icon, Options) within 5 minutes (expires %s).\n", out.when("expires_at"))
	return nil
}

// cmdToken manages bearer tokens: new, ls, revoke.
func (a *app) cmdToken(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usagef("token needs a subcommand: new, ls, revoke")
	}
	sub, rest := args[0], args[1:]
	c, err := a.api(false)
	if err != nil {
		return err
	}
	switch sub {
	case "new":
		fs := a.newFlags("token new", "Usage: veil token new --name N --scope cli|smtp [--expires 30d]")
		name := fs.String("name", "", "token name")
		scope := fs.String("scope", "cli", "cli or smtp")
		expires := fs.String("expires", "", "lifetime such as 30d, 12h or 0 for none")
		if _, err := parseFlags(fs, rest); err != nil {
			return err
		}
		if *name == "" {
			return usagef("token new needs --name")
		}
		if *scope != "cli" && *scope != "smtp" {
			return usagef("--scope must be cli or smtp")
		}
		body := map[string]any{"name": *name, "scope": *scope}
		if *expires != "" && *expires != "0" {
			d, err := parseLifetime(*expires)
			if err != nil {
				return usagef("--expires: %v", err)
			}
			body["expires_in_seconds"] = int64(d / time.Second)
		}
		out := obj{}
		if _, err := c.Do(ctx, "POST", "/v1/tokens", body, &out); err != nil {
			return err
		}
		if a.jsonOut {
			return a.printJSON()
		}
		fmt.Fprintln(a.stdout, out.str("token"))
		fmt.Fprintln(a.stderr, "Shown once. For the CLI, store it in <data>/cli.token or pass --token.")
		return nil
	case "ls":
		fs := a.newFlags("token ls", "Usage: veil token ls [--json]")
		if _, err := parseFlags(fs, rest); err != nil {
			return err
		}
		items, err := c.list(ctx, "/v1/tokens", nil)
		if err != nil {
			return err
		}
		if a.jsonOut {
			return a.printJSON()
		}
		var rows [][]string
		for _, it := range items {
			o := asObj(it)
			rows = append(rows, []string{o.str("id"), o.str("name"), o.str("prefix"), o.str("scope"), o.str("origin"), o.when("created_at"), o.when("last_used_at"), o.when("expires_at")})
		}
		table(a.stdout, []string{"ID", "NAME", "PREFIX", "SCOPE", "ORIGIN", "CREATED", "LAST USED", "EXPIRES"}, rows)
		return nil
	case "revoke":
		fs := a.newFlags("token revoke", "Usage: veil token revoke <id>")
		pos, err := parseFlags(fs, rest)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "token revoke needs the token id"); err != nil {
			return err
		}
		if _, err := c.Do(ctx, "DELETE", "/v1/tokens/"+pos[0], nil, nil); err != nil {
			return err
		}
		fmt.Fprintln(a.stdout, "Revoked.")
		return nil
	}
	return usagef("unknown token subcommand %q", sub)
}

// parseLifetime accepts 30d, 12h, 45m or a bare number of seconds.
func parseLifetime(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return time.Duration(n) * time.Second, nil
	}
	if strings.HasSuffix(s, "d") {
		n, err := strconv.ParseInt(strings.TrimSuffix(s, "d"), 10, 64)
		if err != nil {
			return 0, fmt.Errorf("bad lifetime %q", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("bad lifetime %q", s)
	}
	return d, nil
}

// cmdPw generates a password or passphrase through the server.
func (a *app) cmdPw(ctx context.Context, args []string) error {
	fs := a.newFlags("pw", "Usage: veil pw [--len 20] [--no-symbols] [--no-ambiguous] | veil pw --words 5 [--sep -]")
	length := fs.Int("len", 20, "password length")
	noSymbols := fs.Bool("no-symbols", false, "letters and digits only")
	noAmbiguous := fs.Bool("no-ambiguous", false, "avoid characters that look alike")
	words := fs.Int("words", 0, "generate a passphrase with this many words instead")
	sep := fs.String("sep", "-", "passphrase separator")
	count := fs.Int("n", 1, "how many to print")
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}
	c, err := a.api(false)
	if err != nil {
		return err
	}
	var body any
	if *words > 0 {
		body = map[string]any{"passphrase": map[string]any{"words": *words, "separator": *sep, "capitalize": true, "number": true}}
	} else {
		minSymbols := 1
		if *noSymbols {
			minSymbols = 0
		}
		body = map[string]any{"length": *length, "upper": true, "lower": true, "digits": true, "symbols": !*noSymbols, "min_digits": 1, "min_symbols": minSymbols, "avoid_ambiguous": *noAmbiguous}
	}
	if *count < 1 {
		*count = 1
	}
	for i := 0; i < *count; i++ {
		out := obj{}
		if _, err := c.Do(ctx, "POST", "/v1/generate/password", body, &out); err != nil {
			return err
		}
		fmt.Fprintln(a.stdout, out.str("value"))
	}
	return nil
}
