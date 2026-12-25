package cli

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/SwathiMystery/veil/internal/ids"
)

// cmdIdentity handles identity new, ls, show, rm, restore, totp, gen.
func (a *app) cmdIdentity(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usagef("identity needs a subcommand: new, ls, show, rm, restore, totp, gen")
	}
	sub, rest := args[0], args[1:]
	c, err := a.api(false)
	if err != nil {
		return err
	}
	switch sub {
	case "new":
		return a.identityNew(ctx, c, rest)
	case "ls":
		fs := a.newFlags("identity ls", "Usage: veil identity ls [--q text] [--host example.com] [--favorite] [--deleted] [--json]")
		q := fs.String("q", "", "search label, sites and username")
		host := fs.String("host", "", "only identities matching this site")
		fav := fs.Bool("favorite", false, "favorites only")
		deleted := fs.Bool("deleted", false, "show the trash instead")
		if _, err := parseFlags(fs, rest); err != nil {
			return err
		}
		qs := url.Values{}
		if *q != "" {
			qs.Set("q", *q)
		}
		if *host != "" {
			qs.Set("host", *host)
		}
		if *fav {
			qs.Set("favorite", "1")
		}
		if *deleted {
			qs.Set("deleted", "1")
		}
		qs.Set("limit", "200")
		items, err := c.list(ctx, "/v1/identities", qs)
		if err != nil {
			return err
		}
		if a.jsonOut {
			return a.printJSON()
		}
		var rows [][]string
		for _, it := range items {
			o := asObj(it)
			alias := o.obj("alias")
			aliasCol := alias.str("address")
			if s := alias.str("status"); s != "" && s != "active" {
				aliasCol += " (" + s + ")"
			}
			flags := ""
			if o.boolean("favorite") {
				flags += "*"
			}
			if o.boolean("is_default") {
				flags += "D"
			}
			last := o.when("updated_at")
			if *deleted {
				last = o.when("deleted_at")
			}
			rows = append(rows, []string{o.str("id"), flags, truncate(o.str("label"), 30), truncate(o.str("sites"), 40), aliasCol, o.str("username"), last})
		}
		hdr := "UPDATED"
		if *deleted {
			hdr = "DELETED"
		}
		table(a.stdout, []string{"ID", "", "LABEL", "SITES", "ALIAS", "USERNAME", hdr}, rows)
		return nil
	case "show":
		fs := a.newFlags("identity show", "Usage: veil identity show <id> [--json]")
		pos, err := parseFlags(fs, rest)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "identity show needs the identity id"); err != nil {
			return err
		}
		o := obj{}
		if _, err := c.Do(ctx, "GET", "/v1/identities/"+pos[0], nil, &o); err != nil {
			return err
		}
		if a.jsonOut {
			return a.printJSON()
		}
		a.printIdentity(o)
		return nil
	case "rm":
		fs := a.newFlags("identity rm", "Usage: veil identity rm <id> [--purge]")
		purge := fs.Bool("purge", false, "delete permanently instead of moving to the trash (needs a web session)")
		pos, err := parseFlags(fs, rest)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "identity rm needs the identity id"); err != nil {
			return err
		}
		path := "/v1/identities/" + pos[0]
		if *purge {
			path += "?purge=1"
		}
		if _, err := c.Do(ctx, "DELETE", path, nil, nil); err != nil {
			return err
		}
		if *purge {
			fmt.Fprintln(a.stdout, "Purged.")
		} else {
			fmt.Fprintln(a.stdout, "Moved to the trash for 30 days; its alias now rejects mail. Restore with: veil identity restore", pos[0])
		}
		return nil
	case "restore":
		fs := a.newFlags("identity restore", "Usage: veil identity restore <id>")
		pos, err := parseFlags(fs, rest)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "identity restore needs the identity id"); err != nil {
			return err
		}
		o := obj{}
		if _, err := c.Do(ctx, "POST", "/v1/identities/"+pos[0]+"/restore", nil, &o); err != nil {
			return err
		}
		if a.jsonOut {
			return a.printJSON()
		}
		fmt.Fprintf(a.stdout, "Restored %s (%s)\n", o.str("label"), o.str("id"))
		return nil
	case "totp":
		fs := a.newFlags("identity totp", "Usage: veil identity totp <id> [--set otpauth://... | --secret BASE32 [--issuer X]] [--clear]")
		set := fs.String("set", "", "store this otpauth URI")
		secret := fs.String("secret", "", "store this base32 secret")
		issuer := fs.String("issuer", "", "issuer for --secret")
		clear := fs.Bool("clear", false, "remove the TOTP secret")
		pos, err := parseFlags(fs, rest)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "identity totp needs the identity id"); err != nil {
			return err
		}
		path := "/v1/identities/" + pos[0] + "/totp"
		switch {
		case *clear:
			if _, err := c.Do(ctx, "DELETE", path, nil, nil); err != nil {
				return err
			}
			fmt.Fprintln(a.stdout, "TOTP removed.")
			return nil
		case *set != "" || *secret != "":
			body := map[string]any{}
			if *set != "" {
				body["otpauth_uri"] = *set
			} else {
				body["secret"] = strings.ReplaceAll(strings.ToUpper(*secret), " ", "")
				if *issuer != "" {
					body["issuer"] = *issuer
				}
			}
			o := obj{}
			if _, err := c.Do(ctx, "PUT", path, body, &o); err != nil {
				return err
			}
			fmt.Fprintf(a.stdout, "TOTP stored. Current code %s (%s s left)\n", o.str("code"), o.str("seconds_left"))
			return nil
		}
		o := obj{}
		if _, err := c.Do(ctx, "GET", path, nil, &o); err != nil {
			return err
		}
		if a.jsonOut {
			return a.printJSON()
		}
		fmt.Fprintf(a.stdout, "%s  (%s s left)\n", o.str("code"), o.str("seconds_left"))
		return nil
	case "gen":
		fs := a.newFlags("identity gen", "Usage: veil identity gen <id> email|username|password [--len N] [--no-symbols]")
		length := fs.Int("len", 0, "password length (password only)")
		noSymbols := fs.Bool("no-symbols", false, "letters and digits only (password only)")
		pos, err := parseFlags(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) < 2 {
			return usagef("identity gen needs the identity id and the field (email, username or password)")
		}
		field := pos[1]
		if field != "email" && field != "username" && field != "password" {
			return usagef("field must be email, username or password")
		}
		body := map[string]any{"field": field}
		if field == "password" && (*length > 0 || *noSymbols) {
			opts := map[string]any{}
			if *length > 0 {
				opts["length"] = *length
			}
			if *noSymbols {
				opts["symbols"] = false
				opts["min_symbols"] = 0
			}
			body["options"] = opts
		}
		if field == "email" {
			fmt.Fprintln(a.stderr, "Note: regenerating the email burns the current alias for good.")
		}
		o := obj{}
		if _, err := c.Do(ctx, "POST", "/v1/identities/"+pos[0]+"/generate", body, &o); err != nil {
			return err
		}
		fmt.Fprintln(a.stdout, o.str("value"))
		return nil
	}
	return usagef("unknown identity subcommand %q", sub)
}

func (a *app) identityNew(ctx context.Context, c *Client, rest []string) error {
	fs := a.newFlags("identity new", "Usage: veil identity new <site> [--label L] [--email] [--username] [--password] [--domain D] [--dest ID] [--format words|site|chars|uuid]")
	label := fs.String("label", "", "label (defaults to the site)")
	wantEmail := fs.Bool("email", false, "create an email alias")
	wantUser := fs.Bool("username", false, "generate a username")
	wantPass := fs.Bool("password", false, "generate a password")
	domain := fs.String("domain", "", "alias domain (name or id; default from settings)")
	dest := fs.String("dest", "", "destination id for forwarding (default from settings)")
	format := fs.String("format", "", "alias format: words, site, chars or uuid")
	pos, err := parseFlags(fs, rest)
	if err != nil {
		return err
	}
	if err := need(pos, 1, "identity new needs the site (for example example.com)"); err != nil {
		return err
	}
	site := pos[0]
	want := []string{}
	if *wantEmail {
		want = append(want, "email")
	}
	if *wantUser {
		want = append(want, "username")
	}
	if *wantPass {
		want = append(want, "password")
	}
	if len(want) == 0 {
		want = []string{"email", "username", "password"}
	}
	body := map[string]any{"host": site, "want": want}
	if *label != "" {
		body["label"] = *label
	}
	if *domain != "" {
		id, err := a.domainID(ctx, c, *domain)
		if err != nil {
			return err
		}
		body["domain_id"] = id
	}
	if *dest != "" {
		body["destination_id"] = *dest
	}
	if *format != "" {
		body["alias_format"] = *format
	}
	o := obj{}
	if _, err := c.Do(ctx, "POST", "/v1/identities", body, &o); err != nil {
		return err
	}
	if a.jsonOut {
		return a.printJSON()
	}
	a.printIdentity(o)
	return nil
}

// printIdentity renders the full identity payload of GET /v1/identities/{id}.
func (a *app) printIdentity(o obj) {
	alias := o.obj("alias")
	totp := o.obj("totp")
	pairs := [][2]string{
		{"id", o.str("id")},
		{"label", o.str("label")},
		{"sites", o.str("sites")},
		{"favorite", o.yesno("favorite")},
		{"default", o.yesno("is_default")},
		{"email", alias.str("address")},
		{"alias status", alias.str("status")},
		{"alias policy", alias.str("policy")},
		{"forwarding", alias.yesno("forward")},
		{"username", o.str("username")},
		{"password", o.str("password")},
		{"totp", totp.str("uri")},
		{"notes", o.str("notes")},
		{"created", o.when("created_at")},
		{"updated", o.when("updated_at")},
		{"deleted", o.when("deleted_at")},
	}
	kv(a.stdout, pairs, true)
	if fields := o.list("fields"); len(fields) > 0 {
		fmt.Fprintln(a.stdout, "\nFields:")
		var rows [][]string
		for _, f := range fields {
			fo := asObj(f)
			val := fo.str("value")
			if fo.boolean("sensitive") {
				val = val + "  (sensitive)"
			}
			rows = append(rows, []string{fo.str("id"), fo.str("kind"), fo.str("label"), val})
		}
		table(a.stdout, []string{"ID", "KIND", "LABEL", "VALUE"}, rows)
	}
	if hist := o.list("password_history"); len(hist) > 0 {
		fmt.Fprintln(a.stdout, "\nPassword history:")
		var rows [][]string
		for _, h := range hist {
			ho := asObj(h)
			rows = append(rows, []string{ho.when("replaced_at"), ho.str("password")})
		}
		table(a.stdout, []string{"REPLACED", "PASSWORD"}, rows)
	}
}

// domainID resolves a domain name or id to the id.
func (a *app) domainID(ctx context.Context, c *Client, nameOrID string) (string, error) {
	if ids.Valid(nameOrID) {
		return nameOrID, nil
	}
	name := strings.ToLower(strings.TrimSuffix(nameOrID, "."))
	saved := a.lastBody
	items, err := c.list(ctx, "/v1/domains", nil)
	a.lastBody = saved
	if err != nil {
		return "", err
	}
	for _, it := range items {
		o := asObj(it)
		if strings.EqualFold(o.str("name"), name) || o.str("id") == nameOrID {
			return o.str("id"), nil
		}
	}
	return "", fmt.Errorf("domain %q not found; run veil domain ls", nameOrID)
}

// aliasID resolves an alias address or id to the id.
func (a *app) aliasID(ctx context.Context, c *Client, addrOrID string) (string, error) {
	if ids.Valid(addrOrID) && !strings.Contains(addrOrID, "@") {
		return addrOrID, nil
	}
	addr := strings.ToLower(addrOrID)
	saved := a.lastBody
	items, err := c.list(ctx, "/v1/aliases", nil)
	a.lastBody = saved
	if err != nil {
		return "", err
	}
	for _, it := range items {
		o := asObj(it)
		if strings.EqualFold(o.str("address"), addr) || o.str("id") == addrOrID {
			return o.str("id"), nil
		}
	}
	return "", fmt.Errorf("alias %q not found; run veil alias ls", addrOrID)
}
