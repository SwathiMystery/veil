package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
)

// cmdAlias handles alias ls, disable, enable, forward, policy, rm, restore,
// sync. Aliases are named by address or id.
func (a *app) cmdAlias(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usagef("alias needs a subcommand: ls, show, disable, enable, forward, policy, rm, restore, sync")
	}
	sub, rest := args[0], args[1:]
	c, err := a.api(false)
	if err != nil {
		return err
	}
	if sub == "ls" {
		fs := a.newFlags("alias ls", "Usage: veil alias ls [--identity ID] [--status active|disabled|deleted] [--domain D] [--json]")
		identity := fs.String("identity", "", "only this identity's alias")
		status := fs.String("status", "", "filter by status")
		domain := fs.String("domain", "", "filter by domain name or id")
		if _, err := parseFlags(fs, rest); err != nil {
			return err
		}
		q := url.Values{}
		if *identity != "" {
			q.Set("identity_id", *identity)
		}
		if *status != "" {
			q.Set("status", *status)
		}
		if *domain != "" {
			id, err := a.domainID(ctx, c, *domain)
			if err != nil {
				return err
			}
			q.Set("domain_id", id)
		}
		items, err := c.list(ctx, "/v1/aliases", q)
		if err != nil {
			return err
		}
		if a.jsonOut {
			return a.printJSON()
		}
		var rows [][]string
		for _, it := range items {
			o := asObj(it)
			counters := o.obj("counters")
			sync := "ok"
			if be := o.obj("backend"); be.str("error") != "" {
				sync = "ERROR: " + truncate(be.str("error"), 30)
			} else if be.num("synced_at") == 0 && be.str("cf_rule_id") == "" {
				sync = "pending"
			}
			rows = append(rows, []string{o.str("id"), o.str("address"), o.str("status"), o.str("policy"), o.yesno("forward"), counters.str("forwarded"), counters.str("held"), counters.str("blocked"), o.when("last_inbound_at"), sync})
		}
		table(a.stdout, []string{"ID", "ADDRESS", "STATUS", "POLICY", "FORWARD", "FWD", "HELD", "BLOCKED", "LAST INBOUND", "BACKEND"}, rows)
		return nil
	}
	if len(rest) == 0 {
		return usagef("alias %s needs the alias address", sub)
	}
	switch sub {
	case "show":
		fs := a.newFlags("alias show", "Usage: veil alias show <addr> [--json]")
		pos, err := parseFlags(fs, rest)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "alias show needs the alias address"); err != nil {
			return err
		}
		id, err := a.aliasID(ctx, c, pos[0])
		if err != nil {
			return err
		}
		o := obj{}
		if _, err := c.Do(ctx, "GET", "/v1/aliases/"+id, nil, &o); err != nil {
			return err
		}
		if a.jsonOut {
			return a.printJSON()
		}
		dump(a.stdout, o)
		return nil
	case "disable", "enable":
		id, err := a.aliasID(ctx, c, rest[0])
		if err != nil {
			return err
		}
		status := "active"
		if sub == "disable" {
			status = "disabled"
		}
		return a.patchAlias(ctx, c, id, map[string]any{"status": status})
	case "forward":
		if len(rest) < 2 || (rest[1] != "on" && rest[1] != "off") {
			return usagef("alias forward <addr> on|off")
		}
		id, err := a.aliasID(ctx, c, rest[0])
		if err != nil {
			return err
		}
		return a.patchAlias(ctx, c, id, map[string]any{"forward": rest[1] == "on"})
	case "policy":
		if len(rest) < 2 {
			return usagef("alias policy <addr> unrestricted|approval|locked")
		}
		switch rest[1] {
		case "unrestricted", "approval", "locked":
		default:
			return usagef("policy must be unrestricted, approval or locked")
		}
		id, err := a.aliasID(ctx, c, rest[0])
		if err != nil {
			return err
		}
		return a.patchAlias(ctx, c, id, map[string]any{"policy": rest[1]})
	case "name":
		if len(rest) < 2 {
			return usagef("alias name <addr> <display name>")
		}
		id, err := a.aliasID(ctx, c, rest[0])
		if err != nil {
			return err
		}
		return a.patchAlias(ctx, c, id, map[string]any{"from_name": strings.Join(rest[1:], " ")})
	case "dest":
		if len(rest) < 2 {
			return usagef("alias dest <addr> <destination id>")
		}
		id, err := a.aliasID(ctx, c, rest[0])
		if err != nil {
			return err
		}
		return a.patchAlias(ctx, c, id, map[string]any{"destination_id": rest[1]})
	case "rm":
		id, err := a.aliasID(ctx, c, rest[0])
		if err != nil {
			return err
		}
		if _, err := c.Do(ctx, "DELETE", "/v1/aliases/"+id, nil, nil); err != nil {
			return err
		}
		fmt.Fprintln(a.stdout, "Alias deleted; mail to it is rejected from now on. Restore within 30 days with: veil alias restore", rest[0])
		return nil
	case "restore", "sync":
		id, err := a.aliasID(ctx, c, rest[0])
		if err != nil {
			return err
		}
		o := obj{}
		if _, err := c.Do(ctx, "POST", "/v1/aliases/"+id+"/"+sub, nil, &o); err != nil {
			return err
		}
		if a.jsonOut {
			return a.printJSON()
		}
		fmt.Fprintf(a.stdout, "%s: %s", o.str("address"), o.str("status"))
		if be := o.obj("backend"); be.str("error") != "" {
			fmt.Fprintf(a.stdout, " (backend error: %s)", be.str("error"))
		}
		fmt.Fprintln(a.stdout)
		return nil
	}
	return usagef("unknown alias subcommand %q", sub)
}

func (a *app) patchAlias(ctx context.Context, c *Client, id string, patch map[string]any) error {
	o := obj{}
	if _, err := c.Do(ctx, "PATCH", "/v1/aliases/"+id, patch, &o); err != nil {
		return err
	}
	if a.jsonOut {
		return a.printJSON()
	}
	fmt.Fprintf(a.stdout, "%s: status %s, policy %s, forwarding %s\n", o.str("address"), o.str("status"), o.str("policy"), o.yesno("forward"))
	if be := o.obj("backend"); be.str("error") != "" {
		fmt.Fprintf(a.stdout, "Backend not synced yet: %s (veil retries; or run veil alias sync)\n", be.str("error"))
	}
	return nil
}

// cmdContact handles contact ls <alias>, approve <id>, block <id>, new
// <alias> <email>.
func (a *app) cmdContact(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usagef("contact needs a subcommand: ls <alias>, approve <id>, block <id>, pending <id>, new <alias> <email>, rm <id>")
	}
	sub, rest := args[0], args[1:]
	c, err := a.api(false)
	if err != nil {
		return err
	}
	switch sub {
	case "ls":
		fs := a.newFlags("contact ls", "Usage: veil contact ls <alias> [--status pending|approved|blocked] [--json]")
		status := fs.String("status", "", "filter by status")
		pos, err := parseFlags(fs, rest)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "contact ls needs the alias address"); err != nil {
			return err
		}
		id, err := a.aliasID(ctx, c, pos[0])
		if err != nil {
			return err
		}
		q := url.Values{}
		if *status != "" {
			q.Set("status", *status)
		}
		items, err := c.list(ctx, "/v1/aliases/"+id+"/contacts", q)
		if err != nil {
			return err
		}
		if a.jsonOut {
			return a.printJSON()
		}
		var rows [][]string
		for _, it := range items {
			o := asObj(it)
			rows = append(rows, []string{o.str("id"), o.str("address"), o.str("name"), o.str("status"), o.str("n_in"), o.str("n_out"), o.when("last_inbound_at"), o.str("reverse_alias")})
		}
		table(a.stdout, []string{"ID", "ADDRESS", "NAME", "STATUS", "IN", "OUT", "LAST INBOUND", "REVERSE ALIAS"}, rows)
		return nil
	case "approve", "block", "pending":
		if len(rest) < 1 {
			return usagef("contact %s needs the contact id", sub)
		}
		status := map[string]string{"approve": "approved", "block": "blocked", "pending": "pending"}[sub]
		o := obj{}
		if _, err := c.Do(ctx, "PATCH", "/v1/contacts/"+rest[0], map[string]any{"status": status}, &o); err != nil {
			return err
		}
		if a.jsonOut {
			return a.printJSON()
		}
		fmt.Fprintf(a.stdout, "%s is now %s\n", o.str("address"), o.str("status"))
		return nil
	case "new":
		fs := a.newFlags("contact new", "Usage: veil contact new <alias> <email> [--name N]")
		name := fs.String("name", "", "display name")
		pos, err := parseFlags(fs, rest)
		if err != nil {
			return err
		}
		if len(pos) < 2 {
			return usagef("contact new needs the alias address and the contact email")
		}
		id, err := a.aliasID(ctx, c, pos[0])
		if err != nil {
			return err
		}
		body := map[string]any{"address": pos[1]}
		if *name != "" {
			body["name"] = *name
		}
		o := obj{}
		if _, err := c.Do(ctx, "POST", "/v1/aliases/"+id+"/contacts", body, &o); err != nil {
			return err
		}
		if a.jsonOut {
			return a.printJSON()
		}
		fmt.Fprintf(a.stdout, "Reverse alias for %s:\n  %s\nMail this address from your real mailbox and veil sends it from %s.\n", pos[1], o.str("reverse_alias"), pos[0])
		return nil
	case "rm":
		if len(rest) < 1 {
			return usagef("contact rm needs the contact id")
		}
		if _, err := c.Do(ctx, "DELETE", "/v1/contacts/"+rest[0], nil, nil); err != nil {
			return err
		}
		fmt.Fprintln(a.stdout, "Contact removed.")
		return nil
	}
	return usagef("unknown contact subcommand %q", sub)
}

// cmdRequests lists held senders and approves or blocks them.
func (a *app) cmdRequests(ctx context.Context, args []string) error {
	c, err := a.api(false)
	if err != nil {
		return err
	}
	if len(args) > 0 && (args[0] == "approve" || args[0] == "block") {
		if len(args) < 2 {
			return usagef("requests %s needs the contact id", args[0])
		}
		if _, err := c.Do(ctx, "POST", "/v1/requests/"+args[1]+"/"+args[0], nil, nil); err != nil {
			return err
		}
		if args[0] == "approve" {
			fmt.Fprintln(a.stdout, "Approved; held messages are being forwarded.")
		} else {
			fmt.Fprintln(a.stdout, "Blocked; held messages discarded.")
		}
		return nil
	}
	fs := a.newFlags("requests", "Usage: veil requests [--json] | veil requests approve|block <contact id>")
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}
	items, err := c.list(ctx, "/v1/requests", nil)
	if err != nil {
		return err
	}
	if a.jsonOut {
		return a.printJSON()
	}
	if len(items) == 0 {
		fmt.Fprintln(a.stdout, "No pending requests.")
		return nil
	}
	var rows [][]string
	for _, it := range items {
		o := asObj(it)
		contact := o.obj("contact")
		rows = append(rows, []string{contact.str("id"), contact.str("address"), o.str("alias_address"), o.str("held_count"), truncate(o.str("latest_subject"), 40), o.when("latest_at")})
	}
	table(a.stdout, []string{"CONTACT ID", "FROM", "ALIAS", "HELD", "LATEST SUBJECT", "LATEST"}, rows)
	fmt.Fprintln(a.stdout, "\nveil requests approve <contact id>  forwards the held mail; block discards it.")
	return nil
}

// cmdInbox handles inbox ls, read, raw, release, reply, mark, rm.
func (a *app) cmdInbox(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usagef("inbox needs a subcommand: ls, read, raw, release, reply, mark, rm")
	}
	sub, rest := args[0], args[1:]
	c, err := a.api(false)
	if err != nil {
		return err
	}
	switch sub {
	case "ls":
		fs := a.newFlags("inbox ls", "Usage: veil inbox ls [--alias A] [--identity ID] [--held] [--unread] [--q text] [--limit 50] [--json]")
		alias := fs.String("alias", "", "only this alias (address or id)")
		identity := fs.String("identity", "", "only this identity")
		held := fs.Bool("held", false, "held messages only")
		unread := fs.Bool("unread", false, "unread only")
		q := fs.String("q", "", "search subject and sender")
		limit := fs.Int("limit", 50, "how many to show")
		if _, err := parseFlags(fs, rest); err != nil {
			return err
		}
		qs := url.Values{}
		if *alias != "" {
			id, err := a.aliasID(ctx, c, *alias)
			if err != nil {
				return err
			}
			qs.Set("alias_id", id)
		}
		if *identity != "" {
			qs.Set("identity_id", *identity)
		}
		if *held {
			qs.Set("status", "held")
		}
		if *unread {
			qs.Set("unread", "1")
		}
		if *q != "" {
			qs.Set("q", *q)
		}
		qs.Set("limit", fmt.Sprint(clampLimit(*limit)))
		raw, err := c.Do(ctx, "GET", "/v1/messages?"+qs.Encode(), nil, nil)
		if err != nil {
			return err
		}
		items, next, err := decodeList(raw)
		if err != nil {
			return err
		}
		if a.jsonOut {
			return a.printJSON()
		}
		var rows [][]string
		for _, it := range items {
			o := asObj(it)
			contact := o.obj("contact")
			from := contact.str("name")
			if from == "" {
				from = contact.str("address")
			}
			flag := " "
			if !o.boolean("read") {
				flag = "N"
			}
			rows = append(rows, []string{o.str("id"), flag, o.when("received_at"), truncate(o.str("identity_label"), 18), truncate(from, 28), truncate(o.str("subject"), 40), o.str("status")})
		}
		table(a.stdout, []string{"ID", "", "RECEIVED", "IDENTITY", "FROM", "SUBJECT", "STATUS"}, rows)
		if next != "" {
			fmt.Fprintln(a.stdout, "(more; raise --limit or filter)")
		}
		return nil
	case "read":
		fs := a.newFlags("inbox read", "Usage: veil inbox read <id> [--json]")
		pos, err := parseFlags(fs, rest)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "inbox read needs the message id"); err != nil {
			return err
		}
		o := obj{}
		if _, err := c.Do(ctx, "GET", "/v1/messages/"+pos[0], nil, &o); err != nil {
			return err
		}
		if a.jsonOut {
			return a.printJSON()
		}
		h := o.obj("headers")
		kv(a.stdout, [][2]string{
			{"From", h.str("from")},
			{"To", h.str("to")},
			{"Cc", h.str("cc")},
			{"Reply-To", h.str("reply_to")},
			{"Date", h.str("date")},
			{"Subject", o.str("subject")},
			{"Status", o.str("status")},
			{"Auth", o.str("auth_results")},
			{"Reverse alias", o.str("reverse_alias")},
		}, true)
		fmt.Fprintln(a.stdout)
		fmt.Fprintln(a.stdout, o.str("text"))
		if atts := o.list("attachments"); len(atts) > 0 {
			fmt.Fprintln(a.stdout, "\nAttachments:")
			var rows [][]string
			for _, at := range atts {
				ao := asObj(at)
				rows = append(rows, []string{ao.str("n"), ao.str("name"), ao.str("content_type"), ao.str("size")})
			}
			table(a.stdout, []string{"N", "NAME", "TYPE", "BYTES"}, rows)
		}
		if o.boolean("has_html") {
			fmt.Fprintln(a.stdout, "\n(This message also has an HTML part; open it in the web UI.)")
		}
		if _, err := c.Do(ctx, "PATCH", "/v1/messages/"+pos[0], map[string]any{"read": true}, nil); err != nil {
			fmt.Fprintln(a.stderr, "note: could not mark as read:", err)
		}
		return nil
	case "raw":
		if len(rest) < 1 {
			return usagef("inbox raw needs the message id")
		}
		_, _, body, err := c.Raw(ctx, "GET", "/v1/messages/"+rest[0]+"/raw", "", nil, true)
		if err != nil {
			return err
		}
		_, err = a.stdout.Write(body)
		return err
	case "release":
		fs := a.newFlags("inbox release", "Usage: veil inbox release <id> [--approve]")
		approve := fs.Bool("approve", false, "also approve the sender for future mail")
		pos, err := parseFlags(fs, rest)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "inbox release needs the message id"); err != nil {
			return err
		}
		if _, err := c.Do(ctx, "POST", "/v1/messages/"+pos[0]+"/release", map[string]any{"approve_contact": *approve}, nil); err != nil {
			return err
		}
		fmt.Fprintln(a.stdout, "Forwarding now.")
		return nil
	case "reply":
		fs := a.newFlags("inbox reply", "Usage: veil inbox reply <id> [--body F] < body.txt")
		bodyFile := fs.String("body", "", "read the reply text from this file instead of stdin")
		pos, err := parseFlags(fs, rest)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "inbox reply needs the message id"); err != nil {
			return err
		}
		text, err := a.readBody(*bodyFile)
		if err != nil {
			return err
		}
		o := obj{}
		if _, err := c.Do(ctx, "POST", "/v1/messages/"+pos[0]+"/reply", map[string]any{"text": text}, &o); err != nil {
			return err
		}
		fmt.Fprintf(a.stdout, "Queued reply %s (outbox %s)\n", o.str("message_id"), o.str("outbox_id"))
		return nil
	case "read-mark", "mark":
		if len(rest) < 1 {
			return usagef("inbox %s needs the message id [read|unread]", sub)
		}
		read := len(rest) < 2 || rest[1] != "unread"
		if _, err := c.Do(ctx, "PATCH", "/v1/messages/"+rest[0], map[string]any{"read": read}, nil); err != nil {
			return err
		}
		fmt.Fprintln(a.stdout, "Done.")
		return nil
	case "rm":
		if len(rest) < 1 {
			return usagef("inbox rm needs the message id")
		}
		if _, err := c.Do(ctx, "DELETE", "/v1/messages/"+rest[0], nil, nil); err != nil {
			return err
		}
		fmt.Fprintln(a.stdout, "Deleted.")
		return nil
	}
	return usagef("unknown inbox subcommand %q", sub)
}

func clampLimit(n int) int {
	if n < 1 {
		return 1
	}
	if n > 200 {
		return 200
	}
	return n
}

// readBody reads message text from a file or stdin.
func (a *app) readBody(path string) (string, error) {
	var r io.Reader = a.stdin
	if path != "" {
		f, err := openFile(path)
		if err != nil {
			return "", err
		}
		defer f.Close()
		r = f
	} else if a.isTTY() {
		fmt.Fprintln(a.stderr, "Type the message, end with Ctrl-D:")
	}
	b, err := io.ReadAll(io.LimitReader(r, 25<<20))
	if err != nil {
		return "", fmt.Errorf("read body: %w", err)
	}
	if strings.TrimSpace(string(b)) == "" {
		return "", errors.New("empty message body")
	}
	return string(b), nil
}

// cmdSend composes a new message from an alias.
func (a *app) cmdSend(ctx context.Context, args []string) error {
	fs := a.newFlags("send", "Usage: veil send --from <alias> --to <addr>[,addr] [--cc addr] [--subject S] [--body F] < body.txt")
	from := fs.String("from", "", "alias address or id to send from")
	to := fs.String("to", "", "recipients, comma separated")
	cc := fs.String("cc", "", "cc recipients, comma separated")
	subject := fs.String("subject", "", "subject")
	bodyFile := fs.String("body", "", "read the text from this file instead of stdin")
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}
	if *from == "" || *to == "" {
		return usagef("send needs --from and --to")
	}
	c, err := a.api(false)
	if err != nil {
		return err
	}
	aliasID, err := a.aliasID(ctx, c, *from)
	if err != nil {
		return err
	}
	text, err := a.readBody(*bodyFile)
	if err != nil {
		return err
	}
	body := map[string]any{"alias_id": aliasID, "to": splitAddrs(*to), "subject": *subject, "text": text}
	if *cc != "" {
		body["cc"] = splitAddrs(*cc)
	}
	o := obj{}
	if _, err := c.Do(ctx, "POST", "/v1/messages/send", body, &o); err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "Queued %s (outbox %s)\n", o.str("message_id"), o.str("outbox_id"))
	return nil
}

func splitAddrs(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// cmdOutbox handles outbox ls, retry, rm.
func (a *app) cmdOutbox(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usagef("outbox needs a subcommand: ls, retry, rm")
	}
	sub, rest := args[0], args[1:]
	c, err := a.api(false)
	if err != nil {
		return err
	}
	switch sub {
	case "ls":
		fs := a.newFlags("outbox ls", "Usage: veil outbox ls [--status queued|failed|sent] [--json]")
		status := fs.String("status", "", "filter by status")
		if _, err := parseFlags(fs, rest); err != nil {
			return err
		}
		q := url.Values{}
		if *status != "" {
			q.Set("status", *status)
		}
		items, err := c.list(ctx, "/v1/outbox", q)
		if err != nil {
			return err
		}
		if a.jsonOut {
			return a.printJSON()
		}
		var rows [][]string
		for _, it := range items {
			o := asObj(it)
			rows = append(rows, []string{o.str("id"), o.str("kind"), o.str("alias_address"), o.str("envelope_to"), o.str("status"), o.str("attempts"), o.when("next_attempt_at"), truncate(o.str("last_error"), 40)})
		}
		table(a.stdout, []string{"ID", "KIND", "FROM ALIAS", "TO", "STATUS", "TRIES", "NEXT", "ERROR"}, rows)
		return nil
	case "retry":
		if len(rest) < 1 {
			return usagef("outbox retry needs the id")
		}
		if _, err := c.Do(ctx, "POST", "/v1/outbox/"+rest[0]+"/retry", nil, nil); err != nil {
			return err
		}
		fmt.Fprintln(a.stdout, "Scheduled.")
		return nil
	case "rm":
		if len(rest) < 1 {
			return usagef("outbox rm needs the id")
		}
		if _, err := c.Do(ctx, "DELETE", "/v1/outbox/"+rest[0], nil, nil); err != nil {
			return err
		}
		fmt.Fprintln(a.stdout, "Removed.")
		return nil
	}
	return usagef("unknown outbox subcommand %q", sub)
}
