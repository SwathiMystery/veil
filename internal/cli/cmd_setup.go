package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func openFile(path string) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	return f, nil
}

// cmdDest handles dest add, verify, resend, default, ls, rm.
func (a *app) cmdDest(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usagef("dest needs a subcommand: add email|phone <address>, verify <id> <code>, resend <id>, default <id>, ls, rm <id>")
	}
	sub, rest := args[0], args[1:]
	c, err := a.api(false)
	if err != nil {
		return err
	}
	switch sub {
	case "add":
		if len(rest) < 2 {
			return usagef("dest add email|phone <address>")
		}
		kind := rest[0]
		if kind != "email" && kind != "phone" {
			return usagef("destination kind must be email or phone")
		}
		o := obj{}
		if _, err := c.Do(ctx, "POST", "/v1/destinations", map[string]any{"kind": kind, "address": rest[1]}, &o); err != nil {
			return err
		}
		if a.jsonOut {
			return a.printJSON()
		}
		fmt.Fprintf(a.stdout, "Destination %s added (%s).\n", o.str("address"), o.str("id"))
		fmt.Fprintln(a.stdout, a.destAddHint(ctx, c, o.str("id")))
		return nil
	case "verify":
		if len(rest) < 2 {
			return usagef("dest verify <id> <code>")
		}
		o := obj{}
		if _, err := c.Do(ctx, "POST", "/v1/destinations/"+rest[0]+"/verify", map[string]any{"code": strings.TrimSpace(rest[1])}, &o); err != nil {
			return err
		}
		fmt.Fprintf(a.stdout, "%s verified.\n", o.str("address"))
		return nil
	case "resend":
		if len(rest) < 1 {
			return usagef("dest resend <id>")
		}
		if _, err := c.Do(ctx, "POST", "/v1/destinations/"+rest[0]+"/resend", nil, nil); err != nil {
			return err
		}
		fmt.Fprintln(a.stdout, "Sent.")
		return nil
	case "default":
		if len(rest) < 1 {
			return usagef("dest default <id>")
		}
		o := obj{}
		if _, err := c.Do(ctx, "PATCH", "/v1/destinations/"+rest[0], map[string]any{"is_default": true}, &o); err != nil {
			return err
		}
		fmt.Fprintf(a.stdout, "%s is the default destination.\n", o.str("address"))
		return nil
	case "ls":
		fs := a.newFlags("dest ls", "Usage: veil dest ls [--json]")
		if _, err := parseFlags(fs, rest); err != nil {
			return err
		}
		items, err := c.list(ctx, "/v1/destinations", nil)
		if err != nil {
			return err
		}
		if a.jsonOut {
			return a.printJSON()
		}
		var rows [][]string
		for _, it := range items {
			o := asObj(it)
			verified := "no"
			if o.num("verified_at") > 0 {
				verified = "veil"
			}
			if o.num("cf_verified_at") > 0 {
				if verified == "veil" {
					verified = "veil, cloudflare"
				} else {
					verified = "cloudflare"
				}
			} else if o.str("cf_address_id") != "" {
				verified += " (cloudflare link mailed, not clicked yet)"
			}
			health := "ok"
			if o.num("unhealthy_at") > 0 {
				health = fmt.Sprintf("unhealthy (%s hard bounces)", o.str("hard_bounces"))
			}
			def := ""
			if o.boolean("is_default") {
				def = "default"
			}
			rows = append(rows, []string{o.str("id"), o.str("kind"), o.str("address"), verified, def, health})
		}
		table(a.stdout, []string{"ID", "KIND", "ADDRESS", "VERIFIED", "", "HEALTH"}, rows)
		return nil
	case "rm":
		if len(rest) < 1 {
			return usagef("dest rm <id>")
		}
		if _, err := c.Do(ctx, "DELETE", "/v1/destinations/"+rest[0], nil, nil); err != nil {
			return err
		}
		fmt.Fprintln(a.stdout, "Removed.")
		return nil
	}
	return usagef("unknown dest subcommand %q", sub)
}

// cmdDomain handles domain add, ls, show, dns, check, reconcile, worker, rm.
func (a *app) cmdDomain(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usagef("domain needs a subcommand: add, ls, show, dns, check, reconcile, worker, rm")
	}
	sub, rest := args[0], args[1:]
	c, err := a.api(false)
	if err != nil {
		return err
	}
	switch sub {
	case "add":
		fs := a.newFlags("domain add", "Usage: veil domain add <name> --backend cloudflare_rules|cloudflare_worker|native_smtp [--zone ID] [--reply-domain D] [--catch-all reject|auto_create]")
		backend := fs.String("backend", "", "cloudflare_rules, cloudflare_worker or native_smtp")
		zone := fs.String("zone", "", "Cloudflare zone id (Cloudflare backends; discovered when omitted)")
		reply := fs.String("reply-domain", "", "domain used for reverse aliases (default: the name)")
		catchAll := fs.String("catch-all", "", "reject or auto_create")
		pos, err := parseFlags(fs, rest)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "domain add needs the domain name"); err != nil {
			return err
		}
		switch *backend {
		case "cloudflare_rules", "cloudflare_worker", "native_smtp":
		default:
			return usagef("--backend must be cloudflare_rules, cloudflare_worker or native_smtp")
		}
		body := map[string]any{"name": strings.ToLower(pos[0]), "backend": *backend}
		if *zone != "" {
			body["cf_zone_id"] = *zone
		}
		if *reply != "" {
			body["reply_domain"] = *reply
		}
		if *catchAll != "" {
			body["catch_all"] = *catchAll
		}
		o := obj{}
		if _, err := c.Do(ctx, "POST", "/v1/domains", body, &o); err != nil {
			return err
		}
		if a.jsonOut {
			return a.printJSON()
		}
		d := o.obj("domain")
		fmt.Fprintf(a.stdout, "Domain %s added (%s, backend %s)\n", d.str("name"), d.str("id"), d.str("backend"))
		if s := o.str("worker_secret"); s != "" {
			fmt.Fprintf(a.stdout, "\nWorker secret (shown once; wrangler secret put VEIL_SECRET):\n  %s\n", s)
		}
		if rec := o.obj("dkim_record"); rec.str("name") != "" {
			fmt.Fprintf(a.stdout, "\nDKIM TXT record:\n  %s  IN TXT  \"%s\"\n", rec.str("name"), rec.str("value"))
		}
		fmt.Fprintln(a.stdout, "\nNext: veil domain dns", d.str("name"), "shows the records to publish; veil domain check runs the live checks.")
		return nil
	case "ls":
		fs := a.newFlags("domain ls", "Usage: veil domain ls [--json]")
		if _, err := parseFlags(fs, rest); err != nil {
			return err
		}
		items, err := c.list(ctx, "/v1/domains", nil)
		if err != nil {
			return err
		}
		if a.jsonOut {
			return a.printJSON()
		}
		var rows [][]string
		for _, it := range items {
			o := asObj(it)
			rules := ""
			if o.str("backend") == "cloudflare_rules" {
				rules = o.str("cf_rules_count") + "/" + o.str("cf_rules_limit")
			}
			dns := "unchecked"
			if o.num("dns_checked_at") > 0 {
				dns = map[bool]string{true: "ok", false: "FAIL"}[o.boolean("dns_ok")]
			}
			rows = append(rows, []string{o.str("id"), o.str("name"), o.str("backend"), o.str("catch_all"), dns, o.when("dns_checked_at"), rules, o.str("dkim_selector")})
		}
		table(a.stdout, []string{"ID", "NAME", "BACKEND", "CATCH-ALL", "DNS", "CHECKED", "RULES", "DKIM"}, rows)
		return nil
	}
	if len(rest) < 1 {
		return usagef("domain %s needs the domain name", sub)
	}
	id, err := a.domainID(ctx, c, rest[0])
	if err != nil {
		return err
	}
	switch sub {
	case "show":
		o := obj{}
		if _, err := c.Do(ctx, "GET", "/v1/domains/"+id, nil, &o); err != nil {
			return err
		}
		if a.jsonOut {
			return a.printJSON()
		}
		dump(a.stdout, o)
		return nil
	case "dns", "check":
		method, path := "GET", "/v1/domains/"+id+"/dns"
		if sub == "check" {
			method, path = "POST", "/v1/domains/"+id+"/check"
		}
		var items []any
		if _, err := c.Do(ctx, method, path, nil, &items); err != nil {
			return err
		}
		if a.jsonOut {
			return a.printJSON()
		}
		failed := 0
		for _, it := range items {
			o := asObj(it)
			mark := "ok"
			if !o.boolean("ok") {
				mark = "FAIL"
				failed++
			}
			fmt.Fprintf(a.stdout, "[%s] %s\n", mark, o.str("check"))
			if e := o.str("expected"); e != "" {
				fmt.Fprintf(a.stdout, "      expected: %s\n", e)
			}
			if f := o.str("found"); f != "" {
				fmt.Fprintf(a.stdout, "      found:    %s\n", f)
			}
			if h := o.str("help"); h != "" && !o.boolean("ok") {
				fmt.Fprintf(a.stdout, "      %s\n", h)
			}
		}
		if failed > 0 {
			return fmt.Errorf("%d DNS check(s) failing", failed)
		}
		return nil
	case "reconcile":
		o := obj{}
		if _, err := c.Do(ctx, "POST", "/v1/domains/"+id+"/reconcile", nil, &o); err != nil {
			return err
		}
		if a.jsonOut {
			return a.printJSON()
		}
		fmt.Fprintf(a.stdout, "managed %s, repaired %s, missing %d, unmanaged %d\n", o.str("managed"), o.str("repaired"), len(o.list("missing")), len(o.list("unmanaged")))
		for _, u := range o.list("unmanaged") {
			uo := asObj(u)
			fmt.Fprintf(a.stdout, "  unmanaged rule %s: matches %s, actions %s\n", uo.str("rule_id"), uo.str("matcher"), uo.str("actions"))
		}
		return nil
	case "worker":
		fs := a.newFlags("domain worker", "Usage: veil domain worker <name> [--out DIR]")
		out := fs.String("out", "", "write worker.js and wrangler.toml into this directory")
		if _, err := parseFlags(fs, rest[1:]); err != nil {
			return err
		}
		o := obj{}
		if _, err := c.Do(ctx, "GET", "/v1/domains/"+id+"/worker", nil, &o); err != nil {
			return err
		}
		if a.jsonOut {
			return a.printJSON()
		}
		if *out != "" {
			if err := os.MkdirAll(*out, 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(*out, "worker.js"), []byte(o.str("script")), 0o644); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(*out, "wrangler.toml"), []byte(o.str("wrangler_toml")), 0o644); err != nil {
				return err
			}
			fmt.Fprintf(a.stdout, "Wrote %s/worker.js and %s/wrangler.toml\n", *out, *out)
		} else {
			fmt.Fprintln(a.stdout, "# wrangler.toml")
			fmt.Fprintln(a.stdout, o.str("wrangler_toml"))
			fmt.Fprintln(a.stdout, "# worker.js")
			fmt.Fprintln(a.stdout, o.str("script"))
		}
		if o.boolean("secret_set") {
			fmt.Fprintln(a.stderr, "The worker secret is set. If you lost it, rotate it in the web UI (Domains) and run wrangler secret put VEIL_SECRET again.")
		}
		return nil
	case "rm":
		if _, err := c.Do(ctx, "DELETE", "/v1/domains/"+id, nil, nil); err != nil {
			return err
		}
		fmt.Fprintln(a.stdout, "Domain removed.")
		return nil
	}
	return usagef("unknown domain subcommand %q", sub)
}

// cmdCloudflare lists zones the configured API token can see.
func (a *app) cmdCloudflare(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "zones" {
		return usagef("cloudflare needs the subcommand zones")
	}
	fs := a.newFlags("cloudflare zones", "Usage: veil cloudflare zones [--json]")
	if _, err := parseFlags(fs, args[1:]); err != nil {
		return err
	}
	c, err := a.api(false)
	if err != nil {
		return err
	}
	items, err := c.list(ctx, "/v1/cloudflare/zones", nil)
	if err != nil {
		if IsStatus(err, 409) {
			return fmt.Errorf("%w\n  Set the token first: veil secret set cf_api_token", err)
		}
		return err
	}
	if a.jsonOut {
		return a.printJSON()
	}
	var rows [][]string
	for _, it := range items {
		o := asObj(it)
		rows = append(rows, []string{o.str("zone_id"), o.str("name"), o.str("account_id"), o.yesno("email_routing_enabled")})
	}
	table(a.stdout, []string{"ZONE ID", "NAME", "ACCOUNT", "EMAIL ROUTING"}, rows)
	return nil
}

// cmdSecret handles secret set, ls, rm (online) and rotate-service-key
// (offline, rotate.go).
func (a *app) cmdSecret(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usagef("secret needs a subcommand: set <key> [--stdin], ls, rm <key>, rotate-service-key")
	}
	sub, rest := args[0], args[1:]
	if sub == "rotate-service-key" {
		return a.cmdRotateServiceKey(ctx, rest)
	}
	c, err := a.api(false)
	if err != nil {
		return err
	}
	switch sub {
	case "set":
		fs := a.newFlags("secret set", "Usage: veil secret set <key> [--stdin]   keys: cf_api_token, relay_password")
		stdin := fs.Bool("stdin", false, "read the value from stdin instead of prompting")
		pos, err := parseFlags(fs, rest)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "secret set needs the key"); err != nil {
			return err
		}
		var value string
		if *stdin || !a.isTTY() {
			b, err := io.ReadAll(io.LimitReader(a.stdin, 1<<20))
			if err != nil {
				return fmt.Errorf("read stdin: %w", err)
			}
			value = strings.TrimRight(string(b), "\r\n")
		} else {
			pw, err := a.readPassword("Value for " + pos[0] + ": ")
			if err != nil {
				return err
			}
			value = string(pw)
			zero(pw)
		}
		if value == "" {
			return errors.New("empty value")
		}
		if _, err := c.Do(ctx, "PUT", "/v1/secrets/"+pos[0], map[string]string{"value": value}, nil); err != nil {
			return err
		}
		fmt.Fprintf(a.stdout, "%s stored.\n", pos[0])
		return nil
	case "ls":
		fs := a.newFlags("secret ls", "Usage: veil secret ls [--json]")
		if _, err := parseFlags(fs, rest); err != nil {
			return err
		}
		items, err := c.list(ctx, "/v1/secrets", nil)
		if err != nil {
			return err
		}
		if a.jsonOut {
			return a.printJSON()
		}
		var rows [][]string
		for _, it := range items {
			o := asObj(it)
			rows = append(rows, []string{o.str("key"), o.yesno("set"), o.when("updated_at")})
		}
		table(a.stdout, []string{"KEY", "SET", "UPDATED"}, rows)
		return nil
	case "rm":
		if len(rest) < 1 {
			return usagef("secret rm needs the key")
		}
		if _, err := c.Do(ctx, "DELETE", "/v1/secrets/"+rest[0], nil, nil); err != nil {
			return err
		}
		fmt.Fprintln(a.stdout, "Removed.")
		return nil
	}
	return usagef("unknown secret subcommand %q", sub)
}

// cmdSettings handles settings get [key] and settings set key value.
func (a *app) cmdSettings(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usagef("settings needs a subcommand: get [key], set <key> <value>")
	}
	sub, rest := args[0], args[1:]
	c, err := a.api(false)
	if err != nil {
		return err
	}
	switch sub {
	case "get":
		fs := a.newFlags("settings get", "Usage: veil settings get [key] [--json]")
		pos, err := parseFlags(fs, rest)
		if err != nil {
			return err
		}
		o := obj{}
		if _, err := c.Do(ctx, "GET", "/v1/settings", nil, &o); err != nil {
			return err
		}
		if len(pos) > 0 {
			v, ok := o[pos[0]]
			if !ok {
				return fmt.Errorf("no setting %q", pos[0])
			}
			if a.jsonOut {
				fmt.Fprintf(a.stdout, "%q\n", fmt.Sprint(v))
				return nil
			}
			fmt.Fprintln(a.stdout, o.str(pos[0]))
			return nil
		}
		if a.jsonOut {
			return a.printJSON()
		}
		keys := make([]string, 0, len(o))
		for k := range o {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var pairs [][2]string
		for _, k := range keys {
			pairs = append(pairs, [2]string{k, o.str(k)})
		}
		kv(a.stdout, pairs, false)
		return nil
	case "set":
		if len(rest) < 2 {
			return usagef("settings set <key> <value>")
		}
		o := obj{}
		if _, err := c.Do(ctx, "PATCH", "/v1/settings", map[string]string{rest[0]: strings.Join(rest[1:], " ")}, &o); err != nil {
			return err
		}
		fmt.Fprintf(a.stdout, "%s = %s\n", rest[0], o.str(rest[0]))
		return nil
	}
	return usagef("unknown settings subcommand %q", sub)
}

// cmdImport uploads a CSV, shows the detected format and mapping, and
// commits unless --dry-run.
func (a *app) cmdImport(ctx context.Context, args []string) error {
	fs := a.newFlags("import", "Usage: veil import <file.csv> [--format auto|bitwarden|generic] [--map label=Title,sites=URL,...] [--extra notes|ignore] [--dry-run]")
	format := fs.String("format", "auto", "force a source format (the server detects it when auto)")
	mapping := fs.String("map", "", "override the suggested mapping: field=Column,...")
	extra := fs.String("extra", "notes", "what to do with unmapped columns: notes or ignore")
	dryRun := fs.Bool("dry-run", false, "show the preview and mapping without importing")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if err := need(pos, 1, "import needs the CSV file"); err != nil {
		return err
	}
	if *extra != "notes" && *extra != "ignore" {
		return usagef("--extra must be notes or ignore")
	}
	c, err := a.api(false)
	if err != nil {
		return err
	}
	f, err := openFile(pos[0])
	if err != nil {
		return err
	}
	defer f.Close()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if *format != "" && *format != "auto" {
		_ = mw.WriteField("format", *format)
	}
	part, err := mw.CreateFormFile("file", filepath.Base(pos[0]))
	if err != nil {
		return err
	}
	if _, err := io.Copy(part, f); err != nil {
		return fmt.Errorf("read %s: %w", pos[0], err)
	}
	mw.Close()
	_, _, raw, err := c.Raw(ctx, "POST", "/v1/import", mw.FormDataContentType(), &buf, true)
	if err != nil {
		return err
	}
	preview := obj{}
	if err := decodeInto(raw, &preview); err != nil {
		return err
	}
	suggested := preview.obj("suggested_mapping")
	final := map[string]any{}
	for k, v := range suggested {
		if s, _ := v.(string); s != "" {
			final[k] = s
		}
	}
	if *mapping != "" {
		for _, pair := range strings.Split(*mapping, ",") {
			k, v, ok := strings.Cut(strings.TrimSpace(pair), "=")
			if !ok || k == "" {
				return usagef("--map entries look like field=Column")
			}
			if v == "" {
				delete(final, k)
			} else {
				final[k] = v
			}
		}
	}
	if a.jsonOut && *dryRun {
		return a.printJSON()
	}
	fmt.Fprintf(a.stdout, "Detected format: %s\nColumns: %s\n", preview.str("detected_format"), preview.str("columns"))
	fmt.Fprintln(a.stdout, "Mapping:")
	keys := make([]string, 0, len(final))
	for k := range final {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(a.stdout, "  %-10s <- %s\n", k, final[k])
	}
	if rows := preview.list("preview"); len(rows) > 0 {
		fmt.Fprintf(a.stdout, "Preview (%d rows):\n", len(rows))
		for _, r := range rows {
			switch t := r.(type) {
			case []any:
				fmt.Fprintf(a.stdout, "  %s\n", truncate(asObj(map[string]any{"r": t}).str("r"), 120))
			default:
				fmt.Fprintf(a.stdout, "  %s\n", truncate(asObj(map[string]any{"r": t}).str("r"), 120))
			}
		}
	}
	if *dryRun {
		fmt.Fprintln(a.stdout, "Dry run; nothing imported.")
		return nil
	}
	result := obj{}
	if _, err := c.Do(ctx, "POST", "/v1/import/commit", map[string]any{"upload_id": preview.str("upload_id"), "mapping": final, "extra_columns": *extra}, &result); err != nil {
		return err
	}
	if a.jsonOut {
		return a.printJSON()
	}
	fmt.Fprintf(a.stdout, "Imported %s, skipped %s\n", result.str("created"), result.str("skipped"))
	for _, e := range result.list("errors") {
		fmt.Fprintf(a.stdout, "  error: %s\n", asObj(map[string]any{"e": e}).str("e"))
	}
	return nil
}

func decodeInto(raw []byte, dst any) error {
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

// cmdExport asks for the master password and downloads the vault export.
func (a *app) cmdExport(ctx context.Context, args []string) error {
	fs := a.newFlags("export", "Usage: veil export --format json|csv [--out F] [--include-messages]")
	format := fs.String("format", "json", "json or csv")
	out := fs.String("out", "", "write to this file (default stdout)")
	withMsgs := fs.Bool("include-messages", false, "include stored messages (json only)")
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}
	if *format != "json" && *format != "csv" {
		return usagef("--format must be json or csv")
	}
	if !a.isTTY() {
		return errors.New("export needs a terminal to confirm the master password")
	}
	c, err := a.api(false)
	if err != nil {
		return err
	}
	pw, err := a.readPassword("Master password: ")
	if err != nil {
		return err
	}
	defer zero(pw)
	body, err := json.Marshal(map[string]any{"password": string(pw), "format": *format, "include_messages": *withMsgs})
	if err != nil {
		return err
	}
	_, _, raw, err := c.Raw(ctx, "POST", "/v1/export", "application/json", bytes.NewReader(body), true)
	if err != nil {
		return err
	}
	if *out == "" {
		_, err := a.stdout.Write(raw)
		return err
	}
	if err := writeFile0600(*out, raw); err != nil {
		return err
	}
	fmt.Fprintf(a.stderr, "Wrote %s (%d bytes). It holds every secret in clear text; store it encrypted.\n", *out, len(raw))
	return nil
}

// destAddHint explains how the new destination gets verified. The server
// mails a 6 digit code only when egress is configured (egress_mode relay);
// otherwise the only verification is Cloudflare's own link, which the
// poll job records and "dest ls" shows as "cloudflare". The egress mode
// comes from GET /v1/settings; when that read fails the hint covers both
// cases.
func (a *app) destAddHint(ctx context.Context, c *Client, id string) string {
	settings := obj{}
	saved := a.lastBody
	_, err := c.Do(ctx, "GET", "/v1/settings", nil, &settings)
	a.lastBody = saved
	mode := settings.str("egress_mode")
	if mode == "" {
		mode = "none"
	}
	switch {
	case err == nil && mode == "relay":
		return "veil mails a 6 digit code to that address. Then: veil dest verify " + id + " <code>"
	case err == nil:
		return "No egress is configured (egress_mode " + mode + "), so veil cannot mail a code. If a Cloudflare token is set, Cloudflare mails its own verification link: click it, then run veil dest ls until the row shows cloudflare."
	}
	return "veil mails a 6 digit code when egress is configured (then: veil dest verify " + id + " <code>). With a Cloudflare token set, Cloudflare mails its own verification link: click it and run veil dest ls until the row shows cloudflare."
}
