package mail

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/SwathiMystery/veil/internal/mail/egress"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
	"github.com/SwathiMystery/veil/internal/vault"
)

// This file is the inbox, compose and release service behind httpapi.Mail
// (section 6, messages and sending). Outbox routes are delegated to
// Deps.Outboxer (egress step).

// DefaultPageSize is the GET /v1/messages page size when limit is absent.
const DefaultPageSize = 50

// MaxPageSize caps limit.
const MaxPageSize = 200

func (e *Engine) dec(table, id, col string, blob []byte) (string, error) {
	if len(blob) == 0 {
		return "", nil
	}
	pt, err := e.d.Crypto.Dec(table, id, col, blob)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

// decOrEmpty decrypts a display value, returning "" while locked.
func (e *Engine) decOrEmpty(table, id, col string, blob []byte) string {
	s, err := e.dec(table, id, col, blob)
	if err != nil {
		return ""
	}
	return s
}

func encodeCursor(at int64, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(at, 10) + ":" + id))
}

func decodeCursor(c string) (int64, string, error) {
	if c == "" {
		return 0, "", nil
	}
	b, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil {
		return 0, "", model.BadRequest("bad cursor")
	}
	at, id, ok := strings.Cut(string(b), ":")
	if !ok {
		return 0, "", model.BadRequest("bad cursor")
	}
	n, err := strconv.ParseInt(at, 10, 64)
	if err != nil {
		return 0, "", model.BadRequest("bad cursor")
	}
	return n, id, nil
}

// Messages implements httpapi.Mail. q matches the decrypted subject (when
// unlocked) and the contact address.
func (e *Engine) Messages(ctx context.Context, q model.MessageQuery) ([]model.MessageSummary, string, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = DefaultPageSize
	}
	if limit > MaxPageSize {
		limit = MaxPageSize
	}
	beforeAt, beforeID, err := decodeCursor(q.Cursor)
	if err != nil {
		return nil, "", err
	}
	f := store.MessageFilter{IdentityID: q.IdentityID, Channel: q.Channel, Status: q.Status, Unread: q.Unread, BeforeAt: beforeAt, BeforeID: beforeID}
	if q.AliasID != "" {
		f.AliasIDs = []string{q.AliasID}
	}
	needle := strings.ToLower(strings.TrimSpace(q.Q))
	items := make([]model.MessageSummary, 0, limit)
	next := ""
	// With a search term, scan in pages until the page is full.
	sm := e.newSummarizer()
	for {
		f.Limit = limit + 1
		rows, err := store.ListMessages(ctx, e.d.Store.DB, f)
		if err != nil {
			return nil, "", err
		}
		more := len(rows) > limit
		if more {
			rows = rows[:limit]
		}
		for _, m := range rows {
			s, err := sm.summary(ctx, &m)
			if err != nil {
				return nil, "", err
			}
			if needle != "" && !matches(s, needle) {
				continue
			}
			items = append(items, *s)
			if len(items) == limit {
				next = encodeCursor(m.ReceivedAt, m.ID)
				return items, next, nil
			}
		}
		if !more {
			return items, "", nil
		}
		last := rows[len(rows)-1]
		f.BeforeAt, f.BeforeID = last.ReceivedAt, last.ID
		if needle == "" {
			return items, encodeCursor(last.ReceivedAt, last.ID), nil
		}
	}
}

func matches(s *model.MessageSummary, needle string) bool {
	if strings.Contains(strings.ToLower(s.Subject), needle) {
		return true
	}
	if s.Contact != nil && (strings.Contains(strings.ToLower(s.Contact.Address), needle) || strings.Contains(strings.ToLower(s.Contact.Name), needle)) {
		return true
	}
	return strings.Contains(strings.ToLower(s.AliasAddress), needle)
}

// summarizer builds list rows for one request, remembering the alias,
// identity label, contact and domain lookups so a page of messages from a
// few aliases costs a handful of queries instead of four per row.
type summarizer struct {
	e        *Engine
	aliases  map[string]*model.Alias
	labels   map[string]string
	contacts map[string]*model.MessageContact
	domains  map[string]*model.Domain
}

func (e *Engine) newSummarizer() *summarizer {
	return &summarizer{e: e, aliases: map[string]*model.Alias{}, labels: map[string]string{}, contacts: map[string]*model.MessageContact{}, domains: map[string]*model.Domain{}}
}

func (sm *summarizer) alias(ctx context.Context, id string) *model.Alias {
	if a, ok := sm.aliases[id]; ok {
		return a
	}
	a, err := store.GetAlias(ctx, sm.e.d.Store.DB, id)
	if err != nil {
		a = nil
	}
	sm.aliases[id] = a
	return a
}

func (sm *summarizer) label(ctx context.Context, identityID string) string {
	if l, ok := sm.labels[identityID]; ok {
		return l
	}
	l := ""
	if _, _, labelEnc, err := identityState(ctx, sm.e.d.Store.DB, identityID); err == nil {
		l = sm.e.decOrEmpty("identity", identityID, "label_enc", labelEnc)
	}
	sm.labels[identityID] = l
	return l
}

func (sm *summarizer) domain(ctx context.Context, id string) *model.Domain {
	if d, ok := sm.domains[id]; ok {
		return d
	}
	d, err := store.GetDomain(ctx, sm.e.d.Store.DB, id)
	if err != nil {
		d = nil
	}
	sm.domains[id] = d
	return d
}

func (sm *summarizer) contact(ctx context.Context, contactID string, dom *model.Domain) *model.MessageContact {
	if c, ok := sm.contacts[contactID]; ok {
		return c
	}
	var mc *model.MessageContact
	if c, err := store.GetContact(ctx, sm.e.d.Store.DB, contactID); err == nil {
		mc = sm.e.messageContact(ctx, c, dom)
	}
	sm.contacts[contactID] = mc
	return mc
}

// summary builds the list row for one message.
func (sm *summarizer) summary(ctx context.Context, m *model.Message) (*model.MessageSummary, error) {
	e := sm.e
	s := &model.MessageSummary{
		ID: m.ID, AliasID: m.AliasID, Channel: m.Channel, Direction: m.Direction, Status: m.Status,
		HasAttachments: m.HasAttachments, Read: m.Read, AuthResults: m.AuthResults, ReceivedAt: m.ReceivedAt,
	}
	s.Subject = e.decOrEmpty("message", m.ID, "subject_enc", m.SubjectEnc)
	s.Snippet = e.decOrEmpty("message", m.ID, "snippet_enc", m.SnippetEnc)
	if m.AliasID != "" {
		if a := sm.alias(ctx, m.AliasID); a != nil {
			s.AliasAddress = a.Address
			s.IdentityLabel = sm.label(ctx, a.IdentityID)
			if m.ContactID != "" {
				if mc := sm.contact(ctx, m.ContactID, sm.domain(ctx, a.DomainID)); mc != nil {
					s.Contact = mc
				}
			}
		}
	}
	return s, nil
}

func (e *Engine) messageContact(ctx context.Context, c *model.Contact, dom *model.Domain) *model.MessageContact {
	mc := &model.MessageContact{Address: c.Address, Name: e.decOrEmpty("contact", c.ID, "name_enc", c.NameEnc)}
	if dom != nil {
		mc.ReverseAlias = e.reverseAliasFor(ctx, c, dom)
	}
	return mc
}

// load reads a message row and its decrypted raw bytes (ErrLocked while
// locked).
func (e *Engine) load(ctx context.Context, id string) (*model.Message, []byte, error) {
	m, err := store.GetMessage(ctx, e.d.Store.DB, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, model.NotFound("message")
		}
		return nil, nil, err
	}
	blob, err := store.GetMessageBlob(ctx, e.d.Store.DB, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return m, nil, nil
		}
		return nil, nil, err
	}
	raw, err := e.d.Crypto.Dec("message_blob", id, "raw_enc", blob)
	if err != nil {
		return nil, nil, err
	}
	return m, raw, nil
}

// Message implements httpapi.Mail.
func (e *Engine) Message(ctx context.Context, id string) (*model.MessageDetail, error) {
	m, raw, err := e.load(ctx, id)
	if err != nil {
		return nil, err
	}
	s, err := e.newSummarizer().summary(ctx, m)
	if err != nil {
		return nil, err
	}
	// Subject must be readable here: surface the lock instead of blanks.
	if len(m.SubjectEnc) > 0 {
		if _, err := e.dec("message", m.ID, "subject_enc", m.SubjectEnc); err != nil {
			return nil, err
		}
	}
	d := &model.MessageDetail{MessageSummary: *s, Attachments: []model.AttachmentInfo{}}
	if s.Contact != nil {
		d.ReverseAlias = s.Contact.ReverseAlias
	}
	if raw != nil {
		// Text and HTML only: attachment bodies are measured for the
		// size column, never decoded into memory for the detail view.
		p, err := ParseMessageText(raw)
		if err == nil {
			d.Text = p.Text
			d.HasHTML = p.HasHTML
			d.Attachments = append(d.Attachments, p.Attachments...)
			d.Headers = model.MessageHeaders{
				From: p.Header.Get("From"), To: p.Header.Get("To"), Cc: p.Header.Get("Cc"), ReplyTo: p.Header.Get("Reply-To"),
				Date: p.Header.Get("Date"), MessageID: p.Header.Get("Message-Id"), InReplyTo: p.Header.Get("In-Reply-To"),
			}
			if d.Text == "" && p.HTML != "" {
				d.Text = strings.TrimSpace(HTMLToText(p.HTML))
			}
		}
	}
	if m.Direction == model.DirectionOut {
		d.Outbox, _ = outboxState(ctx, e.d.Store.DB, m.ID)
	}
	return d, nil
}

// Body implements httpapi.Mail: the HTML part and the parts want selects
// (everything for the zero PartRef, the HTML alone, or one part by number
// or Content-ID). Bodies outside the selection are measured, not decoded.
func (e *Engine) Body(ctx context.Context, id string, want model.PartRef) (*model.MessageBody, error) {
	_, raw, err := e.load(ctx, id)
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, model.NotFound("message body")
	}
	sel := SelectAll
	switch {
	case want.HTMLOnly:
		sel = SelectText
	case want.N != 0 || want.CID != "":
		sel = PartSelect{Text: true, N: want.N, CID: want.CID}
	}
	p, err := ParseMessageWith(raw, sel)
	if err != nil {
		return nil, err
	}
	return &model.MessageBody{HTML: []byte(p.HTML), Parts: p.Parts}, nil
}

// Raw implements httpapi.Mail.
func (e *Engine) Raw(ctx context.Context, id string) ([]byte, error) {
	_, raw, err := e.load(ctx, id)
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, model.NotFound("message body")
	}
	return raw, nil
}

// MarkRead implements httpapi.Mail.
func (e *Engine) MarkRead(ctx context.Context, id string, read bool) error {
	err := store.SetMessageRead(ctx, e.d.Store.DB, id, read)
	if errors.Is(err, sql.ErrNoRows) {
		return model.NotFound("message")
	}
	return err
}

// Delete implements httpapi.Mail.
func (e *Engine) Delete(ctx context.Context, id string) error {
	err := store.DeleteMessage(ctx, e.d.Store.DB, id)
	if errors.Is(err, sql.ErrNoRows) {
		return model.NotFound("message")
	}
	return err
}

// Release implements httpapi.Mail: forwards a held or stored message to
// the alias destination now, optionally approving its contact (which also
// releases that contact's other held messages).
func (e *Engine) Release(ctx context.Context, id string, approveContact bool) error {
	m, err := store.GetMessage(ctx, e.d.Store.DB, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return model.NotFound("message")
		}
		return err
	}
	if m.Direction != model.DirectionIn || m.Channel != model.ChannelEmail || m.AliasID == "" {
		return model.Conflict("not_releasable", "Only inbound email can be forwarded.")
	}
	if m.Status != model.MessageHeld && m.Status != model.MessageStored {
		return model.Conflict("not_releasable", "The message is "+m.Status+".")
	}
	// Forward first: a failed forward (vault locked, no body) must not flip
	// the contact to approved behind the user's back.
	if err := e.releaseOne(ctx, m, true); err != nil {
		return err
	}
	if approveContact && m.ContactID != "" {
		if err := store.SetContactStatus(ctx, e.d.Store.DB, m.ContactID, model.ContactApproved); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		return e.ReleaseHeld(ctx, m.ContactID)
	}
	return nil
}

// releaseOne forwards one stored or held message. force ignores
// alias.forward (the user asked for it); destination health and
// verification still apply.
func (e *Engine) releaseOne(ctx context.Context, m *model.Message, force bool) error {
	if e.d.Outbox == nil {
		return model.ErrNotImplemented
	}
	a, err := store.GetAlias(ctx, e.d.Store.DB, m.AliasID)
	if err != nil {
		return model.NotFound("alias")
	}
	dom, err := store.GetDomain(ctx, e.d.Store.DB, a.DomainID)
	if err != nil {
		return model.NotFound("domain")
	}
	dest, err := store.GetDestination(ctx, e.d.Store.DB, a.DestinationID)
	if err != nil {
		return model.Conflict("no_destination", "The alias has no destination.")
	}
	check := *a
	if force {
		check.Forward = true
	}
	if ok, why := CanForward(&check, dest); !ok {
		return model.Conflict("cannot_forward", "Cannot forward: "+why+".")
	}
	var contact *model.Contact
	if m.ContactID != "" {
		contact, err = store.GetContact(ctx, e.d.Store.DB, m.ContactID)
		if err != nil {
			contact = nil
		}
	}
	blob, err := store.GetMessageBlob(ctx, e.d.Store.DB, m.ID)
	if err != nil {
		return model.Conflict("no_body", "The message body is no longer stored.")
	}
	raw, err := e.d.Crypto.Dec("message_blob", m.ID, "raw_enc", blob)
	if err != nil {
		if errors.Is(err, vault.ErrLocked) {
			return err
		}
		return fmt.Errorf("mail: decrypt for release: %w", err)
	}
	if contact == nil {
		h, _, err := ParseHeaders(raw)
		if err != nil {
			return err
		}
		addr, name := senderOf(h, "")
		err = e.d.Store.Tx(ctx, func(tx *sql.Tx) error {
			var err error
			contact, err = e.upsertContact(ctx, tx, a.ID, addr, name, e.now().Unix())
			return err
		})
		if err != nil {
			return err
		}
	}
	if _, err := e.forward(ctx, forwardJob{msg: m, alias: a, domain: dom, contact: contact, dest: dest, raw: raw, source: m.Source}); err != nil {
		return err
	}
	if m.Status == model.MessageHeld {
		return store.SetMessageStatus(ctx, e.d.Store.DB, m.ID, model.MessageStored, "", 0)
	}
	return nil
}

// ReleaseHeld forwards every held message of a contact (approve). It is the
// alias.HeldReleaser used by the alias service. While the vault is locked
// the bodies cannot be read: it returns vault.ErrLocked at once and the
// messages stay held for ReleaseApproved to pick up after the unlock.
func (e *Engine) ReleaseHeld(ctx context.Context, contactID string) error {
	held, err := store.ListHeldByContact(ctx, e.d.Store.DB, contactID)
	if err != nil {
		return err
	}
	_, err = e.releaseAll(ctx, held)
	return err
}

// releaseAll forwards held messages, converting policy refusals (409) into
// stored, stopping at the first lock error. It returns how many it forwarded.
func (e *Engine) releaseAll(ctx context.Context, held []model.Message) (int, error) {
	var firstErr error
	n := 0
	for i := range held {
		m := held[i]
		err := e.releaseOne(ctx, &m, false)
		if err == nil {
			n++
			continue
		}
		if errors.Is(err, vault.ErrLocked) {
			return n, err
		}
		// Forwarding off or no destination: the message stays stored,
		// not held, so it leaves the requests queue.
		var me *model.Error
		if errors.As(err, &me) && me.Status == 409 {
			_ = store.SetMessageStatus(ctx, e.d.Store.DB, m.ID, model.MessageStored, "", 0)
			continue
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return n, firstErr
}

// ReleaseApproved forwards held messages whose contact is already approved,
// which happens when a contact was approved while the vault was locked. The
// alias service calls it from the requests route once the vault is open;
// it is a no-op while locked. It returns how many messages it forwarded.
func (e *Engine) ReleaseApproved(ctx context.Context) (int, error) {
	if e.d.Crypto.Locked() {
		return 0, nil
	}
	rows, err := e.d.Store.DB.QueryContext(ctx, `SELECT m.id FROM message m JOIN contact c ON c.id = m.contact_id
		WHERE m.status = ? AND c.status = ? ORDER BY m.received_at LIMIT 100`, model.MessageHeld, model.ContactApproved)
	if err != nil {
		return 0, fmt.Errorf("mail: list approved held: %w", err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	var held []model.Message
	for _, id := range ids {
		m, err := store.GetMessage(ctx, e.d.Store.DB, id)
		if err != nil {
			continue
		}
		held = append(held, *m)
	}
	return e.releaseAll(ctx, held)
}

// DiscardHeld discards every held message of a contact (block).
func (e *Engine) DiscardHeld(ctx context.Context, contactID string) error {
	_, err := store.DiscardHeldByContact(ctx, e.d.Store.DB, contactID)
	return err
}

// egressReady returns a 409 when sending is not configured.
func (e *Engine) egressReady(ctx context.Context) error {
	if e.d.Outbox == nil {
		return model.ErrNotImplemented
	}
	if mode := e.setting(ctx, model.SettingEgressMode, egress.ModeNone); mode == egress.ModeNone {
		return model.Conflict("egress_not_configured", "Set up outgoing mail under Settings, Delivery, before sending.")
	}
	return nil
}

// senderContext loads what both Reply and Send need and applies rule 1.
func (e *Engine) senderContext(ctx context.Context, aliasID string) (*model.Alias, *model.Domain, error) {
	a, err := store.GetAlias(ctx, e.d.Store.DB, aliasID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, model.NotFound("alias")
		}
		return nil, nil, err
	}
	if a.Status != model.AliasActive {
		return nil, nil, model.Conflict("alias_not_active", "The alias is "+a.Status+".")
	}
	_, deleted, _, err := identityState(ctx, e.d.Store.DB, a.IdentityID)
	if err != nil {
		return nil, nil, err
	}
	if deleted {
		return nil, nil, model.Conflict("identity_deleted", "The identity is in the trash.")
	}
	dom, err := store.GetDomain(ctx, e.d.Store.DB, a.DomainID)
	if err != nil {
		return nil, nil, model.Invalid(map[string]string{"alias_id": "the alias domain is not managed by this instance"})
	}
	if !e.outboundAllowed(ctx, a.ID) {
		return nil, nil, model.ErrRateLimited
	}
	return a, dom, nil
}

// Reply implements httpapi.Mail: an in-app reply from the alias to the
// message's contact (rules 2 to 4 skipped, the session is the authority).
func (e *Engine) Reply(ctx context.Context, id string, req model.ReplyRequest) (*model.SendResult, error) {
	if err := e.egressReady(ctx); err != nil {
		return nil, err
	}
	m, raw, err := e.load(ctx, id)
	if err != nil {
		return nil, err
	}
	if m.ContactID == "" || m.AliasID == "" {
		return nil, model.Conflict("no_contact", "This message has no contact to reply to.")
	}
	if strings.TrimSpace(req.Text) == "" && strings.TrimSpace(req.HTML) == "" {
		return nil, model.Invalid(map[string]string{"text": "required"})
	}
	a, dom, err := e.senderContext(ctx, m.AliasID)
	if err != nil {
		return nil, err
	}
	contact, err := store.GetContact(ctx, e.d.Store.DB, m.ContactID)
	if err != nil {
		return nil, model.NotFound("contact")
	}
	if contact.Status == model.ContactBlocked {
		return nil, model.Conflict("contact_blocked", "The contact is blocked.")
	}
	atts, err := DecodeAttachments(req.Attachments)
	if err != nil {
		if errors.Is(err, ErrAttachmentTooLarge) {
			return nil, model.Invalid(map[string]string{"attachments": "larger than 25 MiB"})
		}
		return nil, err
	}
	subject, refs := "", []string(nil)
	if raw != nil {
		// Headers only: the reply builder needs the subject and the
		// References of the original, not its parts.
		if p, err := ParseMessageWith(raw, SelectHeaders); err == nil {
			subject, _ = p.Header.Subject()
			refs, _ = p.Header.MsgIDList("References")
		}
	}
	if m.MessageIDHdr != "" {
		refs = append(refs, m.MessageIDHdr)
	}
	if subject != "" && !strings.HasPrefix(strings.ToLower(subject), "re:") {
		subject = "Re: " + subject
	}
	built, msgID, err := Compose{
		FromName: e.fromName(ctx, a), From: a.Address, To: []string{contact.Address}, Subject: subject,
		Text: req.Text, HTML: req.HTML, InReplyTo: m.MessageIDHdr, References: refs, Attachments: atts,
		MessageIDDomain: dom.Name, Now: e.now(),
	}.Build()
	if err != nil {
		return nil, composeError(err)
	}
	outboxID, newID, err := e.queueOutbound(ctx, built, msgID, a, dom, contact, []string{contact.Address}, model.OutboxReply, model.SourceApp, m.MessageIDHdr)
	if err != nil {
		return nil, err
	}
	return &model.SendResult{MessageID: newID, OutboxID: outboxID}, nil
}

// Send implements httpapi.Mail: compose from an alias to up to 10
// recipients, creating contacts for each.
func (e *Engine) Send(ctx context.Context, req model.SendRequest) (*model.SendResult, error) {
	if err := e.egressReady(ctx); err != nil {
		return nil, err
	}
	if req.AliasID == "" {
		return nil, model.Invalid(map[string]string{"alias_id": "required"})
	}
	a, dom, err := e.senderContext(ctx, req.AliasID)
	if err != nil {
		return nil, err
	}
	to, err := normalizeList(req.To)
	if err != nil {
		return nil, model.Invalid(map[string]string{"to": "invalid address"})
	}
	cc, err := normalizeList(req.Cc)
	if err != nil {
		return nil, model.Invalid(map[string]string{"cc": "invalid address"})
	}
	if len(to) == 0 {
		return nil, model.Invalid(map[string]string{"to": "at least one recipient"})
	}
	if len(to)+len(cc) > MaxRecipients {
		return nil, model.Invalid(map[string]string{"to": "at most 10 recipients"})
	}
	atts, err := DecodeAttachments(req.Attachments)
	if err != nil {
		if errors.Is(err, ErrAttachmentTooLarge) {
			return nil, model.Invalid(map[string]string{"attachments": "larger than 25 MiB"})
		}
		return nil, err
	}
	// Contacts for every recipient; the first To is the message's contact.
	var first *model.Contact
	now := e.now().Unix()
	err = e.d.Store.Tx(ctx, func(tx *sql.Tx) error {
		for i, addr := range append(append([]string{}, to...), cc...) {
			c, err := e.upsertContact(ctx, tx, a.ID, addr, "", now)
			if err != nil {
				return err
			}
			if c.Status == model.ContactPending {
				c.Status = model.ContactApproved
				if err := store.SetContactStatus(ctx, tx, c.ID, c.Status); err != nil {
					return err
				}
			}
			if i == 0 {
				first = c
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	built, msgID, err := Compose{
		FromName: e.fromName(ctx, a), From: a.Address, To: to, Cc: cc, Subject: req.Subject,
		Text: req.Text, HTML: req.HTML, Attachments: atts, MessageIDDomain: dom.Name, Now: e.now(),
	}.Build()
	if err != nil {
		return nil, composeError(err)
	}
	outboxID, newID, err := e.queueOutbound(ctx, built, msgID, a, dom, first, append(append([]string{}, to...), cc...), model.OutboxSend, model.SourceApp, "")
	if err != nil {
		return nil, err
	}
	return &model.SendResult{MessageID: newID, OutboxID: outboxID}, nil
}

func composeError(err error) error {
	switch {
	case errors.Is(err, ErrNoRecipients):
		return model.Invalid(map[string]string{"to": "at least one recipient"})
	case errors.Is(err, ErrTooManyRecipients):
		return model.Invalid(map[string]string{"to": "at most 10 recipients"})
	case errors.Is(err, ErrBadAddress):
		return model.Invalid(map[string]string{"to": err.Error()})
	case errors.Is(err, ErrTooLarge):
		return model.Invalid(map[string]string{"attachments": "message larger than 25 MiB"})
	}
	return err
}

// OTPCodes implements httpapi.Mail: codes from the last 15 minutes of mail
// to the identity's alias, newest message first.
func (e *Engine) OTPCodes(ctx context.Context, identityID string) ([]model.OTPCode, error) {
	a, err := store.GetAliasByIdentity(ctx, e.d.Store.DB, identityID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return []model.OTPCode{}, nil
		}
		return nil, err
	}
	since := e.now().Add(-OTPWindowSeconds * time.Second).Unix()
	rows, err := store.ListMessages(ctx, e.d.Store.DB, store.MessageFilter{AliasIDs: []string{a.ID}, Direction: model.DirectionIn, SinceAt: since, Limit: 50})
	if err != nil {
		return nil, err
	}
	out := []model.OTPCode{}
	for _, m := range rows {
		if m.Channel != model.ChannelEmail {
			continue
		}
		subject, err := e.dec("message", m.ID, "subject_enc", m.SubjectEnc)
		if err != nil {
			return nil, err
		}
		text := ""
		if blob, err := store.GetMessageBlob(ctx, e.d.Store.DB, m.ID); err == nil {
			raw, err := e.d.Crypto.Dec("message_blob", m.ID, "raw_enc", blob)
			if err != nil {
				return nil, err
			}
			// Text parts only; attachments are not decoded for code scanning.
			if p, err := ParseMessageText(raw); err == nil {
				text = p.Text
				if strings.TrimSpace(text) == "" {
					text = HTMLToText(p.HTML)
				}
			}
		}
		from := ""
		if m.ContactID != "" {
			if c, err := store.GetContact(ctx, e.d.Store.DB, m.ContactID); err == nil {
				from = c.Address
			}
		}
		for _, code := range ExtractCodes(subject, text) {
			out = append(out, model.OTPCode{Code: code, ReceivedAt: m.ReceivedAt, From: from, MessageID: m.ID})
		}
	}
	return out, nil
}

// Outbox implements httpapi.Mail by delegation.
func (e *Engine) Outbox(ctx context.Context, status string) ([]model.OutboxView, error) {
	if e.d.Outboxer == nil {
		return nil, model.ErrNotImplemented
	}
	return e.d.Outboxer.Outbox(ctx, status)
}

// RetryOutbox implements httpapi.Mail by delegation.
func (e *Engine) RetryOutbox(ctx context.Context, id string) error {
	if e.d.Outboxer == nil {
		return model.ErrNotImplemented
	}
	return e.d.Outboxer.RetryOutbox(ctx, id)
}

// DeleteOutbox implements httpapi.Mail by delegation.
func (e *Engine) DeleteOutbox(ctx context.Context, id string) error {
	if e.d.Outboxer == nil {
		return model.ErrNotImplemented
	}
	return e.d.Outboxer.DeleteOutbox(ctx, id)
}

// TestEgress implements httpapi.Mail by delegation.
func (e *Engine) TestEgress(ctx context.Context, to string) (bool, string, error) {
	if e.d.Outboxer == nil {
		return false, "", model.ErrNotImplemented
	}
	return e.d.Outboxer.TestEgress(ctx, to)
}

// ExpireHeld is the held_expire job body: discards held messages past
// held_until. It returns the number discarded.
func (e *Engine) ExpireHeld(ctx context.Context) (int64, error) {
	return store.ExpireHeld(ctx, e.d.Store.DB, e.now().Unix())
}
