package e2e

// The native_smtp round trip of docs/SPEC.md section 15 (Integration):
// setup through the API, a native domain with its DKIM key, a destination
// verified through the code mail the relay stub captured, mail into the
// port 25 listener, the message and outbox rows, the forwarded message as
// the relay received it, a DKIM signed reply from the stub Gmail relayed
// back to the shop, two rejected replies, forwarding while the vault is
// locked, and the purge that makes the listener answer 550.

import (
	"bytes"
	"net/http"
	"strings"
	"testing"

	gosmtp "github.com/emersion/go-smtp"
)

func TestNativeForwardReplyLockAndPurge(t *testing.T) {
	h := newHarness(t)
	h.setupAndLogin()
	h.configureRelay()

	const (
		domainName = "alias.e2e.test"
		owner      = "owner@gmail.e2e.test"
		shop       = "jane@store.e2e.test"
		support    = "support@store.e2e.test"
	)
	dom := h.addDomain(domainName, "native_smtp")
	dest := h.createDestination(owner)
	dest = h.verifyDestinationByMail(dest)

	// The verification mail itself left through the relay, DKIM signed with
	// the domain key veil just generated.
	verify := h.relay.wait(t, func(m relayMsg) bool { return strings.Contains(string(m.Data), "veil verification code") })
	if verify.Authenticated != relayUser {
		t.Errorf("relay session authenticated as %q, want %q", verify.Authenticated, relayUser)
	}
	h.verifyDKIM(verify.Data, domainName)

	it := h.createIdentity("shop.example", dom.Domain.ID, dest.ID)
	alias := it.Alias.Address
	aliasID := it.Alias.ID
	if !strings.HasSuffix(alias, "@"+domainName) {
		t.Fatalf("alias %q is not on %s", alias, domainName)
	}
	if it.Alias.DomainBackend != "native_smtp" {
		t.Errorf("alias domain backend %q", it.Alias.DomainBackend)
	}

	// 1. The shop mails the alias through the port 25 listener.
	const firstSubject = "Your order 4711 has shipped"
	raw := storeMail(alias, "order-4711@store.e2e.test", firstSubject)
	res := h.smtpSend("bounce-123@mail.store.e2e.test", []string{alias}, raw)
	if res.Stage != "" {
		t.Fatalf("inbound refused at %s: %d %s", res.Stage, res.Code, res.Text)
	}
	if !strings.HasPrefix(res.QueueText, "2.0.0 Queued as ") {
		t.Fatalf("DATA reply %q", res.QueueText)
	}

	// The message row exists as soon as 250 was said.
	msgs := h.messages(aliasID)
	if len(msgs) != 1 {
		t.Fatalf("messages after one inbound: %+v", msgs)
	}
	first := msgs[0]
	if first.Direction != "in" || first.Channel != "email" || first.Subject != firstSubject || first.AliasAddress != alias {
		t.Errorf("message row: %+v", first)
	}
	if first.Contact == nil || first.Contact.Address != shop || !strings.HasPrefix(first.Contact.ReverseAlias, "ra+") || !strings.HasSuffix(first.Contact.ReverseAlias, "@"+domainName) {
		t.Errorf("message contact: %+v", first.Contact)
	}
	if first.AuthResults == "" {
		t.Error("auth_results empty; veil must run its own DKIM verification")
	}
	// And the outbox row, kind forward to the destination.
	var fwdRow outboxRow
	for _, row := range h.outbox() {
		if row.Kind == "forward" {
			fwdRow = row
		}
	}
	if fwdRow.ID == "" || len(fwdRow.EnvelopeTo) != 1 || fwdRow.EnvelopeTo[0] != owner || fwdRow.AliasAddress != alias {
		t.Fatalf("outbox forward row: %+v", h.outbox())
	}

	// 2. The relay stub receives the forward.
	fwd := h.relay.wait(t, func(m relayMsg) bool {
		return len(m.To) == 1 && m.To[0] == owner && bytes.Contains(m.Data, []byte("X-Veil-Alias:"))
	})
	if fwd.From != "b+"+fwdRow.ID+"@"+domainName {
		t.Errorf("envelope from %q, want VERP b+%s@%s", fwd.From, fwdRow.ID, domainName)
	}
	jane := h.contactFor(aliasID, shop)
	supportContact := h.contactFor(aliasID, support)
	if jane.ReverseAlias == supportContact.ReverseAlias {
		t.Error("sender and Reply-To contacts share a reverse alias")
	}
	p := parseMessage(t, fwd.Data)
	from := p.address(t, "From")
	if from.Address != jane.ReverseAlias {
		t.Errorf("From address %q, want the contact's reverse alias %q", from.Address, jane.ReverseAlias)
	}
	if from.Name != "Jane Doe (jane at store.e2e.test)" {
		t.Errorf("From display name %q: forged suffix must go, sender_at suffix must be added", from.Name)
	}
	if rt := p.address(t, "Reply-To"); rt.Address != supportContact.ReverseAlias {
		t.Errorf("Reply-To %q, want the reverse alias of %s (%s)", rt.Address, support, supportContact.ReverseAlias)
	}
	if to := p.address(t, "To"); to.Address != alias {
		t.Errorf("To %q, want the alias %q", to.Address, alias)
	}
	p.absent(t, "Return-Path", "Sender", "Disposition-Notification-To", "Received-SPF", "ARC-Seal", "ARC-Message-Signature", "ARC-Authentication-Results")
	p.absentPrefix(t, "X-Original-")
	for _, sig := range p.header["Dkim-Signature"] {
		if strings.Contains(sig, "d=store.e2e.test") {
			t.Errorf("the sender's DKIM-Signature must be stripped: %q", sig)
		}
	}
	ars := p.header["Authentication-Results"]
	ours, forged, others := 0, 0, 0
	for _, v := range ars {
		switch {
		case strings.Contains(v, "forged.example"):
			forged++
		case strings.HasPrefix(v, publicHostName+";"):
			ours++
		default:
			others++
		}
	}
	if ours != 1 || forged != 0 || others != 1 {
		t.Errorf("Authentication-Results: ours=%d forged=%d others=%d in %q", ours, forged, others, ars)
	}
	for name, want := range map[string]string{
		"Message-Id":                "<order-4711@store.e2e.test>",
		"Subject":                   firstSubject,
		"Date":                      "Mon, 01 Dec 2025 09:59:58 +0000",
		"List-Unsubscribe":          "<mailto:unsub@store.e2e.test>",
		"Content-Type":              "text/plain; charset=utf-8",
		"X-Veil-Alias":              alias,
		"X-Veil-Contact":            jane.ReverseAlias,
		"X-Veil-Loop":               h.svcs.InstanceID,
		"Mime-Version":              "1.0",
		"Content-Transfer-Encoding": "8bit",
	} {
		if got := p.header.Get(name); got != want {
			t.Errorf("header %s = %q, want %q", name, got, want)
		}
	}
	if recv := p.header["Received"]; len(recv) != 2 || !strings.Contains(recv[0], "by "+publicHostName+" (veil) for <"+alias+">") {
		t.Errorf("Received trail %q: want veil's line first and the original kept", recv)
	}
	if !bytes.Equal(p.body, bodyOf(raw)) {
		t.Errorf("forwarded body differs from the original:\n%q\n%q", p.body, bodyOf(raw))
	}
	h.verifyDKIM(fwd.Data, domainName)
	waitFor(t, "message status forwarded", func() bool {
		for _, m := range h.messages(aliasID) {
			if m.ID == first.ID && m.Status == "forwarded" {
				return true
			}
		}
		return false
	})
	if c := h.contactFor(aliasID, shop); c.NIn != 1 || c.Status != "pending" {
		t.Errorf("contact after one inbound: %+v", c)
	}

	// 3. The owner replies from Gmail; the message is DKIM signed by the
	// stub Gmail whose key the stub resolver publishes.
	gmail := h.newDKIMKey("gmail.e2e.test", "g1")
	reply := gmail.sign(t, gmailReply(owner, jane.ReverseAlias, "order-4711@store.e2e.test", "reply-1@gmail.e2e.test"))
	res = h.smtpSend(owner, []string{jane.ReverseAlias}, reply)
	if res.Stage != "" {
		t.Fatalf("reply refused at %s: %d %s", res.Stage, res.Code, res.Text)
	}
	if !strings.HasPrefix(res.QueueText, "2.0.0 Queued as ") {
		t.Errorf("reply DATA reply %q", res.QueueText)
	}
	relayed := h.relay.wait(t, func(m relayMsg) bool { return len(m.To) == 1 && m.To[0] == shop })
	if !strings.HasPrefix(relayed.From, "b+") || !strings.HasSuffix(relayed.From, "@"+domainName) {
		t.Errorf("relayed envelope from %q, want a VERP address on %s", relayed.From, domainName)
	}
	rp := parseMessage(t, relayed.Data)
	if f := rp.address(t, "From"); f.Address != alias || f.Name != strings.SplitN(alias, "@", 2)[0] {
		t.Errorf("relayed From %q <%s>, want the alias local part and address", f.Name, f.Address)
	}
	if to := rp.address(t, "To"); to.Address != shop {
		t.Errorf("relayed To %q, want %s", to.Address, shop)
	}
	for name, want := range map[string]string{
		"Subject":     "Re: " + firstSubject,
		"In-Reply-To": "<order-4711@store.e2e.test>",
		"References":  "<order-4711@store.e2e.test>",
	} {
		if got := rp.header.Get(name); got != want {
			t.Errorf("relayed header %s = %q, want %q", name, got, want)
		}
	}
	if mid := rp.header.Get("Message-Id"); mid == "<reply-1@gmail.e2e.test>" || !strings.HasSuffix(mid, "@"+domainName+">") {
		t.Errorf("relayed Message-ID %q must be fresh and on the alias domain", mid)
	}
	rp.absent(t, "Received", "Return-Path", "Sender", "Reply-To", "X-Mailer", "User-Agent", "X-Originating-IP", "Disposition-Notification-To", "Authentication-Results")
	rp.absentPrefix(t, "X-Google-")
	rp.absentPrefix(t, "X-Ms-")
	for _, sig := range rp.header["Dkim-Signature"] {
		if strings.Contains(sig, "d=gmail.e2e.test") {
			t.Errorf("Gmail's DKIM-Signature must not travel on: %q", sig)
		}
	}
	h.verifyDKIM(relayed.Data, domainName)
	text := textBody(t, rp)
	if !strings.Contains(text, "You wrote to "+shop+" and you can reach me at "+alias+".") {
		t.Errorf("relayed body must unmask the reverse alias and mask the owner:\n%s", text)
	}
	if strings.Contains(text, owner) || strings.Contains(text, "ra+") {
		t.Errorf("relayed body leaks the owner or a reverse alias:\n%s", text)
	}
	if !strings.Contains(text, "Thanks Jane, Wednesday works.") {
		t.Errorf("relayed body lost its content:\n%s", text)
	}
	waitFor(t, "out message sent", func() bool {
		for _, m := range h.messages(aliasID) {
			if m.Direction == "out" && m.Status == "sent" && m.Subject == "Re: "+firstSubject {
				return true
			}
		}
		return false
	})
	if c := h.contactFor(aliasID, shop); c.NOut != 1 {
		t.Errorf("contact n_out after the reply: %+v", c)
	}
	rowsBefore := len(h.outbox())

	// 4. Rejected replies. The owner's unsigned reply is refused with 550 at
	// DATA (rule 4, envelope matched a verified destination); a stranger's
	// reply is accepted and discarded so there is no oracle.
	unsigned := gmailReply(owner, jane.ReverseAlias, "order-4711@store.e2e.test", "reply-2@gmail.e2e.test")
	res = h.smtpSend(owner, []string{jane.ReverseAlias}, unsigned)
	if res.Stage != "data" || res.Code != 550 || !strings.Contains(res.Text, "Reply not authorized") {
		t.Errorf("unsigned owner reply: stage %q code %d %q, want 550 Reply not authorized at DATA", res.Stage, res.Code, res.Text)
	}
	stranger := gmail.sign(t, gmailReply("mallory@gmail.e2e.test", jane.ReverseAlias, "order-4711@store.e2e.test", "reply-3@gmail.e2e.test"))
	res = h.smtpSend("mallory@gmail.e2e.test", []string{jane.ReverseAlias}, stranger)
	if res.Stage != "" || !strings.Contains(res.QueueText, "Queued as") {
		t.Errorf("stranger reply must be accepted and discarded, got stage %q code %d %q / %q", res.Stage, res.Code, res.Text, res.QueueText)
	}
	if n := len(h.outbox()); n != rowsBefore {
		t.Errorf("rejected replies must not reach the outbox: %d rows, had %d", n, rowsBefore)
	}

	// 5. Lock the vault mid run: identity reads answer 423, forwarding
	// continues on M class rows that become readable after unlock.
	h.call(http.MethodPost, "/v1/vault/lock", nil, http.StatusNoContent, nil)
	if code := h.errorCode(http.MethodGet, "/v1/identities", nil, http.StatusLocked); code != "vault_locked" {
		t.Errorf("identity read while locked: %q, want vault_locked", code)
	}
	if code := h.errorCode(http.MethodGet, "/v1/messages?alias_id="+aliasID, nil, http.StatusLocked); code != "vault_locked" {
		t.Errorf("inbox read while locked: %q, want vault_locked", code)
	}
	const secondSubject = "Your order 4712 is on its way"
	raw2 := storeMail(alias, "order-4712@store.e2e.test", secondSubject)
	res = h.smtpSend("bounce-124@mail.store.e2e.test", []string{alias}, raw2)
	if res.Stage != "" {
		t.Fatalf("inbound while locked refused at %s: %d %s", res.Stage, res.Code, res.Text)
	}
	fwd2 := h.relay.wait(t, func(m relayMsg) bool {
		return len(m.To) == 1 && m.To[0] == owner && bytes.Contains(m.Data, []byte("Message-ID: <order-4712@store.e2e.test>"))
	})
	p2 := parseMessage(t, fwd2.Data)
	if f := p2.address(t, "From"); f.Address != jane.ReverseAlias {
		t.Errorf("locked forward From %q, want %q", f.Address, jane.ReverseAlias)
	}
	if !bytes.Equal(p2.body, bodyOf(raw2)) {
		t.Error("locked forward body differs from the original")
	}
	h.verifyDKIM(fwd2.Data, domainName)

	h.call(http.MethodPost, "/v1/vault/unlock", map[string]string{"password": testPassword}, http.StatusNoContent, nil)
	var lockedMsg messageSummary
	waitFor(t, "the message received while locked to be readable", func() bool {
		for _, m := range h.messages(aliasID) {
			if m.Channel == "email" && m.Direction == "in" && m.Subject == secondSubject {
				lockedMsg = m
				return m.Status == "forwarded"
			}
		}
		return false
	})
	var detail struct {
		Text    string `json:"text"`
		Headers struct {
			MessageID string `json:"message_id"`
		} `json:"headers"`
		ReverseAlias string `json:"reverse_alias"`
	}
	h.call(http.MethodGet, "/v1/messages/"+lockedMsg.ID, nil, http.StatusOK, &detail)
	if !strings.Contains(detail.Text, "your order 4711 has shipped") || detail.Headers.MessageID != "<order-4712@store.e2e.test>" || detail.ReverseAlias != jane.ReverseAlias {
		t.Errorf("message stored while locked: %+v", detail)
	}
	inbound := 0
	for _, m := range h.messages(aliasID) {
		if m.Channel == "email" && m.Direction == "in" {
			inbound++
		}
	}
	if inbound != 2 {
		t.Errorf("%d inbound email rows, want 2", inbound)
	}

	// 6. Purge the identity: the address is burned and the listener answers
	// 550 for the alias and its reverse aliases.
	h.call(http.MethodDelete, "/v1/identities/"+it.ID+"?purge=1", nil, http.StatusNoContent, nil)
	if code := h.errorCode(http.MethodGet, "/v1/identities/"+it.ID, nil, http.StatusNotFound); code != "not_found" {
		t.Errorf("purged identity read: %q", code)
	}
	res = h.smtpSend("bounce-125@mail.store.e2e.test", []string{alias}, raw)
	if res.Stage != "rcpt" || res.Code != 550 || res.Enh != (gosmtp.EnhancedCode{5, 1, 1}) {
		t.Errorf("RCPT to the purged alias: stage %q code %d enh %v %q, want 550 5.1.1", res.Stage, res.Code, res.Enh, res.Text)
	}
	res = h.smtpSend(owner, []string{jane.ReverseAlias}, reply)
	if res.Stage != "rcpt" || res.Code != 550 {
		t.Errorf("RCPT to a reverse alias of the purged alias: stage %q code %d %q, want 550", res.Stage, res.Code, res.Text)
	}
	// A new identity can never get the burned address back.
	var burned int
	if err := h.store.DB.QueryRowContext(h.ctx, `SELECT COUNT(*) FROM burned_address WHERE address = ?`, alias).Scan(&burned); err != nil || burned != 1 {
		t.Errorf("burned_address rows for %s: %d (%v)", alias, burned, err)
	}
}
