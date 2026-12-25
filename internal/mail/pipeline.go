package mail

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-message/textproto"

	"github.com/SwathiMystery/veil/internal/alias"
	"github.com/SwathiMystery/veil/internal/ids"
	mailauth "github.com/SwathiMystery/veil/internal/mail/auth"
	"github.com/SwathiMystery/veil/internal/mail/egress"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
)

// Engine implements Pipeline (RCPT resolution and the post-DATA pipeline of
// section 7.6), the httpapi.Mail inbox service (service.go) and the held
// message release the alias service calls. One Engine is shared by the SMTP
// listener, the Cloudflare ingress and the HTTP handlers.
type Engine struct {
	d Deps
	// regexes caches compiled catch-all patterns by pattern text, so a
	// domain's regex is compiled once rather than per catch-all miss.
	regexes sync.Map
}

// Crypter is the subset of *vault.Vault the mail core needs.
type Crypter interface {
	Enc(table, id, col string, pt []byte) ([]byte, error)
	Dec(table, id, col string, blob []byte) ([]byte, error)
	EncS(table, id, col string, pt []byte) ([]byte, error)
	DecS(table, id, col string, blob []byte) ([]byte, error)
	Locked() bool
}

// SettingsReader reads one setting; httpapi.Settings satisfies it.
type SettingsReader interface {
	Get(ctx context.Context, key string) (string, error)
}

// Auditor writes audit rows; httpapi.Audit satisfies it.
type Auditor interface {
	Log(ctx context.Context, actor, event, detail string)
}

// Limiter is the rate limit hook (package ratelimit, auth step). Allow
// records one event under key and reports whether the limit holds. nil
// means unlimited.
type Limiter interface {
	Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, error)
}

// BounceHandler correlates a DSN to its outbox row (egress step). nil means
// bounces are only stored as system messages.
type BounceHandler interface {
	HandleBounce(ctx context.Context, outboxID string, raw []byte) error
}

// Outboxer serves the outbox routes of httpapi.Mail (egress step). nil
// returns not_implemented for them.
type Outboxer interface {
	Outbox(ctx context.Context, status string) ([]model.OutboxView, error)
	RetryOutbox(ctx context.Context, id string) error
	DeleteOutbox(ctx context.Context, id string) error
	TestEgress(ctx context.Context, to string) (bool, string, error)
}

// Config is the instance identity the pipeline stamps on mail.
type Config struct {
	// PublicHost is the authserv-id and the "by" host of Received lines.
	PublicHost string
	// SMTPHostname is the second authserv-id whose pre-existing
	// Authentication-Results are stripped.
	SMTPHostname string
	// InstanceID is the X-Veil-Loop marker (meta.instance_id).
	InstanceID string
}

// Deps wires an Engine.
type Deps struct {
	Store    *store.Store
	Crypto   Crypter
	Outbox   egress.Queue // nil: nothing is forwarded or relayed, mail is stored only
	Settings SettingsReader
	Audit    Auditor
	Limiter  Limiter
	Bounces  BounceHandler
	Outboxer Outboxer
	Verifier *mailauth.Verifier
	Logger   *slog.Logger
	Config   Config
	Now      func() time.Time
}

// Rate limit keys and limits of section 4.7, plus the limits this package
// adds where the spec left inbound paths unlimited.
const (
	LimitInboundPerAlias   = 200
	LimitOutboundPerAlias  = 50
	LimitOutboundGlobal    = 500
	LimitAutoCreatePerHour = 20
	// LimitBouncePerDomain caps bounce messages (b+<id>@domain) per domain
	// per hour: every bounce writes an inbox notice.
	LimitBouncePerDomain = 200
	// LimitRejectNoticesPerContact caps the "Reply not relayed" notices a
	// stranger can push into the inbox through one reverse alias per hour.
	// Refusals from a verified destination are always surfaced.
	LimitRejectNoticesPerContact = 3
)

// NewEngine builds the engine. Store and Crypto are required.
func NewEngine(d Deps) (*Engine, error) {
	if d.Store == nil || d.Crypto == nil {
		return nil, errors.New("mail: store and crypto are required")
	}
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Verifier == nil {
		d.Verifier = &mailauth.Verifier{}
	}
	return &Engine{d: d}, nil
}

var _ Pipeline = (*Engine)(nil)

func (e *Engine) now() time.Time { return e.d.Now() }

func (e *Engine) setting(ctx context.Context, key, def string) string {
	if e.d.Settings == nil {
		return def
	}
	v, err := e.d.Settings.Get(ctx, key)
	if err != nil || v == "" {
		return def
	}
	return v
}

// allow consults the limiter. A limiter error fails closed (the persistent
// counter's contract): a storage problem defers mail with a temporary
// failure instead of lifting every limit.
func (e *Engine) allow(ctx context.Context, key string, limit int, window time.Duration) bool {
	if e.d.Limiter == nil {
		return true
	}
	ok, err := e.d.Limiter.Allow(ctx, key, limit, window)
	if err != nil {
		e.d.Logger.Warn("mail: rate limiter failed, denying", "key", key, "err", err)
		return false
	}
	return ok
}

func (e *Engine) audit(ctx context.Context, actor, event, detail string) {
	if e.d.Audit != nil {
		e.d.Audit.Log(ctx, actor, event, detail)
	}
}

// Reply texts.
const (
	replyRelayDenied = "5.7.1 Relay not permitted"
	replyNoSuchUser  = "5.1.1 No such address"
	replyRateLimit   = "4.7.1 Rate limit, try later"
	replyTryLater    = "4.3.0 Try again later"
	replyNotAuth     = "5.7.1 Reply not authorized"
	replyTooMany     = "5.6.0 Too many header lines"
	replyMalformed   = "5.6.0 Malformed message"
)

// ResolveRecipient implements Pipeline (section 7.4 RCPT order). The
// domain may use any backend; the SMTP listener checks Target.Domain.Backend
// itself when it must refuse non native domains.
func (e *Engine) ResolveRecipient(ctx context.Context, address string) (Target, Decision, string) {
	norm := NormalizeAddress(address)
	if norm == "" {
		return Target{}, Reject550, replyNoSuchUser
	}
	local, host := LocalOf(norm), DomainOf(norm)
	dom, err := store.GetDomainByHost(ctx, e.d.Store.DB, strings.ToLower(host))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Target{Address: norm, LocalPart: local}, Reject550, replyRelayDenied
		}
		e.d.Logger.Error("mail: domain lookup", "err", err)
		return Target{}, TempFail451, replyTryLater
	}
	t := Target{Address: norm, LocalPart: local, Domain: dom}
	p := alias.ParseLocalPart(local)
	switch p.Kind {
	case alias.LocalBounce:
		// Only deliveries this instance made can bounce: an unknown id is
		// refused at RCPT so random b+ addresses cannot fill the inbox, and
		// the per domain bounce limit bounds the rest.
		t.Kind, t.OutboxID = TargetBounce, p.OutboxID
		ob, err := store.GetOutbox(ctx, e.d.Store.DB, p.OutboxID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return t, Reject550, replyNoSuchUser
			}
			e.d.Logger.Error("mail: outbox lookup", "err", err)
			return t, TempFail451, replyTryLater
		}
		t.Outbox = ob
		if !e.allow(ctx, "in:bounce:domain:"+dom.ID, LimitBouncePerDomain, time.Hour) {
			return t, TempFail451, replyRateLimit
		}
		return t, Accept, ""
	case alias.LocalReverse:
		t.Kind, t.Token, t.Extension = TargetReverseAlias, p.Token, p.Extension
		c, err := store.GetContactByToken(ctx, e.d.Store.DB, p.Token)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return t, Reject550, replyNoSuchUser
			}
			return t, TempFail451, replyTryLater
		}
		a, err := store.GetAlias(ctx, e.d.Store.DB, c.AliasID)
		if err != nil {
			return t, Reject550, replyNoSuchUser
		}
		_, deleted, _, err := identityState(ctx, e.d.Store.DB, a.IdentityID)
		if err != nil {
			return t, TempFail451, replyTryLater
		}
		if a.Status != model.AliasActive || deleted {
			return t, Reject550, replyNoSuchUser
		}
		t.Contact, t.Alias = c, a
		// Replies count against the alias inbound limit like any other
		// mail to it (every refusal may write an inbox notice).
		if !e.allow(ctx, "in:alias:"+a.ID, LimitInboundPerAlias, time.Hour) {
			return t, TempFail451, replyRateLimit
		}
		return t, Accept, ""
	case alias.LocalInvalid:
		return t, Reject550, replyNoSuchUser
	}
	// Alias, with optional extension. Only the domain name routes aliases;
	// a reply_domain that differs from the name carries reverse aliases only.
	if host != dom.Name {
		return t, Reject550, replyNoSuchUser
	}
	t.Kind, t.Extension = TargetAlias, p.Extension
	var a *model.Alias
	a, err = store.GetAliasByAddress(ctx, e.d.Store.DB, local+"@"+dom.Name)
	if errors.Is(err, sql.ErrNoRows) && p.Extension != "" {
		a, err = store.GetAliasByAddress(ctx, e.d.Store.DB, p.Base+"@"+dom.Name)
		if err == nil && !a.AllowExtensions {
			a, err = nil, sql.ErrNoRows
		}
	}
	if errors.Is(err, sql.ErrNoRows) {
		if p.Extension != "" {
			return t, Reject550, replyNoSuchUser
		}
		a, err = e.autoCreate(ctx, dom, p.Base)
		if err != nil {
			if errors.Is(err, errNoCatchAll) {
				return t, Reject550, replyNoSuchUser
			}
			e.d.Logger.Error("mail: catch-all create", "err", err)
			return t, TempFail451, replyTryLater
		}
		t.AutoCreated = true
	} else if err != nil {
		e.d.Logger.Error("mail: alias lookup", "err", err)
		return t, TempFail451, replyTryLater
	}
	t.Alias = a
	if p.InitiateTo != "" {
		t.Kind, t.InitiateTo = TargetInitiate, p.InitiateTo
	}
	if a.Status == model.AliasDeleted {
		return t, Reject550, replyNoSuchUser
	}
	if !e.allow(ctx, "in:alias:"+a.ID, LimitInboundPerAlias, time.Hour) {
		return t, TempFail451, replyRateLimit
	}
	if d, err := store.GetDestination(ctx, e.d.Store.DB, a.DestinationID); err == nil {
		t.Destination = d
	}
	return t, Accept, ""
}

// catchAllRegex returns the compiled catch-all pattern, cached by text.
func (e *Engine) catchAllRegex(pattern string) (*regexp.Regexp, error) {
	if v, ok := e.regexes.Load(pattern); ok {
		return v.(*regexp.Regexp), nil
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	e.regexes.Store(pattern, re)
	return re, nil
}

var errNoCatchAll = errors.New("mail: no catch-all")

// autoCreate implements the catch-all of section 7.4 step 4: identity with
// label "auto: <local>" (M class while locked) plus an alias with the
// defaults, both inside one transaction.
func (e *Engine) autoCreate(ctx context.Context, dom *model.Domain, local string) (*model.Alias, error) {
	if dom.CatchAll != model.CatchAllAutoCreate {
		return nil, errNoCatchAll
	}
	if err := alias.ValidateLocalPart(local); err != nil {
		return nil, errNoCatchAll
	}
	if dom.CatchAllRegex != "" {
		re, err := e.catchAllRegex(dom.CatchAllRegex)
		if err != nil || !re.MatchString(local) {
			return nil, errNoCatchAll
		}
	}
	// The destination new aliases forward to: the setting, else the
	// derived default (alias.DefaultDestination), like POST /v1/aliases.
	dest, err := alias.DefaultDestination(ctx, e.d.Store.DB, e.setting(ctx, model.SettingDefaultDestinationID, ""))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errNoCatchAll
		}
		return nil, err
	}
	destID := dest.ID
	if !e.allow(ctx, "autocreate:domain:"+dom.ID, LimitAutoCreatePerHour, time.Hour) {
		return nil, errNoCatchAll
	}
	now := e.now().Unix()
	address := local + "@" + dom.Name
	var a *model.Alias
	err = e.d.Store.Tx(ctx, func(tx *sql.Tx) error {
		burned, err := store.IsBurned(ctx, tx, address)
		if err != nil {
			return err
		}
		if burned {
			return errNoCatchAll
		}
		identityID := ids.New()
		labelEnc, err := e.d.Crypto.Enc("identity", identityID, "label_enc", []byte("auto: "+local))
		if err != nil {
			return err
		}
		sitesEnc, err := e.d.Crypto.Enc("identity", identityID, "sites_enc", []byte("[]"))
		if err != nil {
			return err
		}
		if err := insertIdentity(ctx, tx, identityID, labelEnc, sitesEnc, now); err != nil {
			return err
		}
		a = &model.Alias{
			ID: ids.New(), IdentityID: identityID, DomainID: dom.ID, LocalPart: local, Address: address,
			Format: model.AliasFormatCustom, Status: model.AliasActive,
			Policy:          e.setting(ctx, model.SettingDefaultPolicy, model.PolicyUnrestricted),
			Forward:         e.setting(ctx, model.SettingDefaultForward, "1") != "0",
			KeepCopy:        e.setting(ctx, model.SettingDefaultKeepCopy, "1") != "0",
			AllowExtensions: true,
			DestinationID:   destID,
			BackendSyncedAt: now,
			CreatedAt:       now, UpdatedAt: now,
		}
		if !alias.ValidPolicy(alias.Policy(a.Policy)) {
			a.Policy = model.PolicyUnrestricted
		}
		return store.InsertAlias(ctx, tx, a)
	})
	if err != nil {
		return nil, err
	}
	e.audit(ctx, "system", "alias_auto_created", HashedAddress(address))
	return a, nil
}

// Handle implements Pipeline (section 7.6).
func (e *Engine) Handle(ctx context.Context, in Inbound) (Decision, string, error) {
	if len(in.Raw) > MaxMessageBytes {
		return Reject550, "5.3.4 Message too large", nil
	}
	h, _, err := ParseHeaders(in.Raw)
	if err != nil {
		if errors.Is(err, ErrTooManyHeaders) {
			return Reject550, replyTooMany, nil
		}
		return Reject550, replyMalformed, nil
	}
	// Step 1: the recipient as RCPT classified it. The ingress hands the
	// Target over so the limiter is consulted once per recipient; a Handle
	// without one (tests, other callers) resolves here.
	var t Target
	if in.Target != nil && in.Target.Address == NormalizeAddress(in.EnvelopeTo) && in.Target.Address != "" {
		t = *in.Target
	} else {
		var dec Decision
		var text string
		t, dec, text = e.ResolveRecipient(ctx, in.EnvelopeTo)
		if dec != Accept {
			return dec, text, nil
		}
	}
	if in.ReceivedAt.IsZero() {
		in.ReceivedAt = e.now()
	}
	if loop, why := IsLoop(h, e.d.Config.InstanceID, t.Kind == TargetReverseAlias); loop {
		e.d.Logger.Warn("mail: loop dropped", "reason", why, "to", t.Address)
		return Accept, "loop dropped", nil
	}
	auth := e.d.Verifier.Verify(ctx, in.Raw)

	switch t.Kind {
	case TargetBounce:
		return e.handleBounce(ctx, in, t)
	case TargetReverseAlias:
		return e.handleReply(ctx, in, t, h, auth, t.Contact, t.Alias)
	case TargetInitiate:
		if dec, text, handled := e.tryInitiate(ctx, in, t, h, auth); handled {
			return dec, text, nil
		}
		return e.handleInbound(ctx, in, t, h, auth)
	default:
		return e.handleInbound(ctx, in, t, h, auth)
	}
}

// senderOf picks the contact address and name for an inbound message: the
// single From mailbox, else the envelope sender.
func senderOf(h textproto.Header, envelopeFrom string) (address, name string) {
	if a, ok := SingleFrom(h); ok {
		if n := NormalizeAddress(a.Address); n != "" {
			return n, a.Name
		}
	}
	if n := NormalizeAddress(envelopeFrom); n != "" {
		return n, ""
	}
	return "unknown@unknown.invalid", ""
}

// handleInbound is the alias path (steps 4 to 6).
func (e *Engine) handleInbound(ctx context.Context, in Inbound, t Target, h textproto.Header, auth mailauth.Result) (Decision, string, error) {
	a := t.Alias
	senderAddr, senderName := senderOf(h, in.EnvelopeFrom)
	now := in.ReceivedAt
	// Headers, the first text parts and attachment metadata are all the
	// pipeline needs; attachment bodies are not decoded here.
	parsed, _ := ParseMessageText(in.Raw)
	subject := ""
	msgIDHdr, inReplyTo := "", ""
	if parsed != nil {
		subject, _ = parsed.Header.Subject()
		msgIDHdr, _ = parsed.Header.MessageID()
		if l, err := parsed.Header.MsgIDList("In-Reply-To"); err == nil && len(l) > 0 {
			inReplyTo = l[0]
		}
	}

	var (
		contact *model.Contact
		verdict Verdict
		msg     *model.Message
	)
	err := e.d.Store.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		contact, err = e.upsertContact(ctx, tx, a.ID, senderAddr, senderName, now.Unix())
		if err != nil {
			return err
		}
		_, deleted, _, err := identityState(ctx, tx, a.IdentityID)
		if err != nil {
			return err
		}
		verdict = Decide(a, contact, deleted, now)
		if verdict.Counter != "" {
			if err := store.BumpAliasCounter(ctx, tx, a.ID, verdict.Counter, true, now.Unix()); err != nil {
				return err
			}
		} else if verdict.Store {
			if err := store.TouchAliasInbound(ctx, tx, a.ID, now.Unix()); err != nil {
				return err
			}
		}
		if !verdict.Store {
			return nil
		}
		if err := store.BumpContactIn(ctx, tx, contact.ID, now.Unix()); err != nil {
			return err
		}
		msg = &model.Message{
			ID: ids.New(), AliasID: a.ID, ContactID: contact.ID, Channel: model.ChannelEmail, Direction: model.DirectionIn,
			Status: verdict.Status, MessageIDHdr: msgIDHdr, InReplyTo: inReplyTo, Size: int64(len(in.Raw)),
			AuthResults: auth.Summary(), Source: in.Source, ReceivedAt: now.Unix(), HeldUntil: verdict.HeldUntil,
		}
		if parsed != nil {
			msg.HasAttachments = len(parsed.Attachments) > 0
		}
		snippet := ""
		if parsed != nil {
			snippet = Snippet(parsed.Text, parsed.HTML)
		}
		return e.storeMessage(ctx, tx, msg, subject, snippet, in.Raw)
	})
	if err != nil {
		e.d.Logger.Error("mail: store inbound", "err", err, "alias", a.Address)
		return TempFail451, replyTryLater, err
	}
	if t.AutoCreated {
		e.d.Logger.Info("mail: catch-all created alias", "alias", a.Address)
	}
	switch verdict.Outcome {
	case alias.DiscardBlocked, alias.DiscardDeleted:
		e.d.Logger.Info("mail: discarded", "alias", a.Address, "outcome", verdict.Outcome.String())
		return Accept, "discarded", nil
	case alias.Hold:
		return Accept, "held as " + msg.ID, nil
	}
	// Side effects after the commit: forward when allowed.
	if verdict.Forward {
		if ok, why := CanForward(a, t.Destination); ok {
			if _, err := e.forward(ctx, forwardJob{msg: msg, alias: a, domain: t.Domain, contact: contact, dest: t.Destination, raw: in.Raw, auth: &auth, source: in.Source}); err != nil {
				e.d.Logger.Error("mail: forward", "err", err, "message", msg.ID)
			}
		} else {
			e.d.Logger.Info("mail: stored only", "alias", a.Address, "reason", why)
		}
	}
	return Accept, "queued as " + msg.ID, nil
}

// upsertContact finds or creates the contact row of an alias for an
// external address; the display name is stored M class while locked.
func (e *Engine) upsertContact(ctx context.Context, tx *sql.Tx, aliasID, address, name string, now int64) (*model.Contact, error) {
	c, err := store.GetContactByAddress(ctx, tx, aliasID, address)
	if err == nil {
		return c, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	tok, err := alias.NewReverseToken()
	if err != nil {
		return nil, err
	}
	c = &model.Contact{ID: ids.New(), AliasID: aliasID, Address: address, ReverseToken: tok, Status: model.ContactPending, FirstSeenAt: now}
	if name = strings.TrimSpace(StripCRLF(name)); name != "" {
		enc, err := e.d.Crypto.Enc("contact", c.ID, "name_enc", []byte(name))
		if err != nil {
			return nil, err
		}
		c.NameEnc = enc
	}
	if err := store.InsertContact(ctx, tx, c); err != nil {
		return nil, err
	}
	return c, nil
}

// storeMessage encrypts subject, snippet and raw and inserts the row and
// its blob.
func (e *Engine) storeMessage(ctx context.Context, tx *sql.Tx, msg *model.Message, subject, snippet string, raw []byte) error {
	var err error
	if subject != "" {
		if msg.SubjectEnc, err = e.d.Crypto.Enc("message", msg.ID, "subject_enc", []byte(subject)); err != nil {
			return err
		}
	}
	if snippet != "" {
		if msg.SnippetEnc, err = e.d.Crypto.Enc("message", msg.ID, "snippet_enc", []byte(snippet)); err != nil {
			return err
		}
	}
	rawEnc, err := e.d.Crypto.Enc("message_blob", msg.ID, "raw_enc", raw)
	if err != nil {
		return err
	}
	if err := store.InsertMessage(ctx, tx, msg); err != nil {
		return err
	}
	return store.InsertMessageBlob(ctx, tx, msg.ID, rawEnc)
}

// forwardJob is one forward to build and enqueue.
type forwardJob struct {
	msg     *model.Message
	alias   *model.Alias
	domain  *model.Domain
	contact *model.Contact
	dest    *model.Destination
	raw     []byte
	auth    *mailauth.Result // nil: verify now
	source  string
}

// reverseAliasFor renders the contact's reverse alias per the
// reverse_alias_include_sender setting.
func (e *Engine) reverseAliasFor(ctx context.Context, c *model.Contact, dom *model.Domain) string {
	if e.setting(ctx, model.SettingReverseAliasIncludeSender, "0") == "1" {
		return alias.ReverseAliasWithSender(c.ReverseToken, c.Address, dom.ReplyDomain)
	}
	return alias.ReverseAlias(c.ReverseToken, dom.ReplyDomain)
}

// forward builds the forwarded message and enqueues it. It returns the
// outbox id.
func (e *Engine) forward(ctx context.Context, job forwardJob) (string, error) {
	if e.d.Outbox == nil {
		return "", errors.New("mail: no outbox configured")
	}
	auth := job.auth
	if auth == nil {
		r := e.d.Verifier.Verify(ctx, job.raw)
		auth = &r
	}
	h, _, err := ParseHeaders(job.raw)
	if err != nil {
		return "", err
	}
	senderName := ""
	if a, ok := SingleFrom(h); ok {
		senderName = a.Name
	}
	now := e.now()
	in := ForwardInput{
		Raw:             job.raw,
		AliasAddress:    job.alias.Address,
		ReverseAlias:    e.reverseAliasFor(ctx, job.contact, job.domain),
		SenderAddress:   job.contact.Address,
		SenderName:      senderName,
		DisplayNameMode: e.setting(ctx, model.SettingDisplayNameMode, DisplayNameSenderAt),
		AuthResults:     auth.Header(e.d.Config.PublicHost),
		AuthservIDs:     []string{e.d.Config.PublicHost, e.d.Config.SMTPHostname},
		PublicHost:      e.d.Config.PublicHost,
		InstanceID:      e.d.Config.InstanceID,
		Source:          job.source,
		Banner:          e.setting(ctx, model.SettingBannerEnabled, "0") == "1",
		Now:             now,
		ReplyToResolver: func(address, name string) (string, error) {
			var c *model.Contact
			err := e.d.Store.Tx(ctx, func(tx *sql.Tx) error {
				var err error
				c, err = e.upsertContact(ctx, tx, job.alias.ID, address, name, now.Unix())
				return err
			})
			if err != nil {
				return "", err
			}
			return e.reverseAliasFor(ctx, c, job.domain), nil
		},
	}
	if e.d.Config.PublicHost == "" {
		in.AuthResults = ""
	}
	raw, err := BuildForward(in)
	if err != nil {
		return "", err
	}
	id, err := e.d.Outbox.Enqueue(ctx, egress.Item{
		Kind: model.OutboxForward, MessageID: job.msg.ID, AliasID: job.alias.ID, DestinationID: job.dest.ID,
		Envelope: egress.Envelope{From: alias.VERPAddress(alias.VERPPlaceholderID, job.domain.Name), To: []string{job.dest.Address}},
		Raw:      raw, Sign: true,
	})
	if err != nil {
		_ = store.SetMessageStatus(ctx, e.d.Store.DB, job.msg.ID, job.msg.Status, "enqueue: "+err.Error(), 0)
		return "", fmt.Errorf("mail: enqueue forward: %w", err)
	}
	return id, nil
}

// handleBounce stores a DSN as a system message and hands it to the egress
// bounce correlator.
func (e *Engine) handleBounce(ctx context.Context, in Inbound, t Target) (Decision, string, error) {
	ref := t.Outbox
	if ref == nil {
		var err error
		if ref, err = store.GetOutbox(ctx, e.d.Store.DB, t.OutboxID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return Reject550, replyNoSuchUser, nil
			}
			return TempFail451, replyTryLater, err
		}
	}
	aliasID := ref.AliasID
	status := dsnStatus(in.Raw)
	subject := "Delivery failed"
	if status != "" {
		subject += " (" + status + ")"
	}
	body := "A delivery report arrived for outbox item " + t.OutboxID + "."
	if status != "" {
		body += " Status: " + status + "."
	}
	if err := e.systemMessage(ctx, aliasID, subject, body, in.Source); err != nil {
		return TempFail451, replyTryLater, err
	}
	if e.d.Bounces != nil {
		if berr := e.d.Bounces.HandleBounce(ctx, t.OutboxID, in.Raw); berr != nil {
			e.d.Logger.Warn("mail: bounce handler", "err", berr, "outbox", t.OutboxID)
		}
	}
	return Accept, "bounce recorded", nil
}

var reDSNStatus = regexp.MustCompile(`(?mi)^Status:\s*([245]\.\d{1,3}\.\d{1,3})`)

// dsnStatus extracts the first RFC 3464 Status field of a bounce.
func dsnStatus(raw []byte) string {
	m := reDSNStatus.FindSubmatch(raw)
	if m == nil {
		return ""
	}
	return string(m[1])
}

// systemMessage inserts an inbox notice (channel system). aliasID may be "".
func (e *Engine) systemMessage(ctx context.Context, aliasID, subject, body, source string) error {
	now := e.now()
	raw := []byte("From: veil <noreply@veil.invalid>\r\nSubject: " + StripCRLF(subject) + "\r\nDate: " + now.UTC().Format(time.RFC1123Z) +
		"\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + body + "\r\n")
	msg := &model.Message{
		ID: ids.New(), AliasID: aliasID, Channel: model.ChannelSystem, Direction: model.DirectionIn, Status: model.MessageStored,
		Size: int64(len(raw)), Source: model.SourceSystem, ReceivedAt: now.Unix(),
	}
	if source != "" {
		msg.Source = model.SourceSystem
	}
	return e.d.Store.Tx(ctx, func(tx *sql.Tx) error {
		return e.storeMessage(ctx, tx, msg, subject, Snippet(body, ""), raw)
	})
}

// outboundAllowed is rule 5 and the in-app sending limit: per alias daily
// and global daily counters.
func (e *Engine) outboundAllowed(ctx context.Context, aliasID string) bool {
	if !e.allow(ctx, "out:alias:"+aliasID, LimitOutboundPerAlias, 24*time.Hour) {
		return false
	}
	return e.allow(ctx, "out:global", LimitOutboundGlobal, 24*time.Hour)
}

// handleReply is the reverse alias path of section 7.8.
func (e *Engine) handleReply(ctx context.Context, in Inbound, t Target, h textproto.Header, auth mailauth.Result, contact *model.Contact, a *model.Alias) (Decision, string, error) {
	_, deleted, _, err := identityState(ctx, e.d.Store.DB, a.IdentityID)
	if err != nil {
		return TempFail451, replyTryLater, err
	}
	dests, err := store.ListDestinations(ctx, e.d.Store.DB)
	if err != nil {
		return TempFail451, replyTryLater, err
	}
	verdict := AuthorizeReply(ReplyAuthInput{
		Contact: contact, Alias: a, IdentityDeleted: deleted,
		FromHeaders: h.Values("From"), EnvelopeFrom: in.EnvelopeFrom,
		Recipient: t.Address, ReverseToken: contact.ReverseToken,
		ToHeaders: h.Values("To"), CcHeaders: h.Values("Cc"),
		Destinations: dests, Auth: auth,
		CountersAllow: func() bool { return e.outboundAllowed(ctx, a.ID) },
	})
	reverse := alias.ReverseAlias(contact.ReverseToken, t.Domain.ReplyDomain)
	if !verdict.OK {
		return e.rejectReply(ctx, in, a, contact, reverse, verdict)
	}
	id, msgID, err := e.relay(ctx, in.Raw, a, t.Domain, contact, dests, model.OutboxReply, in.Source)
	if err != nil {
		e.d.Logger.Error("mail: relay reply", "err", err)
		return TempFail451, replyTryLater, err
	}
	e.audit(ctx, "smtp:"+in.RemoteIP, "reply_relayed", HashedAddress(contact.Address)+" via "+a.Address)
	_ = id
	return Accept, "relayed as " + msgID, nil
}

// rejectReply audits, posts the system notice and answers 550 or 250. A
// refusal of mail from a verified destination is always surfaced; notices
// about strangers writing to a reverse alias are capped per contact and
// hour so a leaked reverse alias cannot flood the inbox (the audit log
// keeps every event).
func (e *Engine) rejectReply(ctx context.Context, in Inbound, a *model.Alias, contact *model.Contact, reverse string, v ReplyAuth) (Decision, string, error) {
	hashed := HashedAddress(in.EnvelopeFrom)
	e.audit(ctx, "smtp:"+in.RemoteIP, "reply_rejected", fmt.Sprintf("rule %d: %s (%s)", v.Rule, v.Reason, hashed))
	notify := v.EnvelopeMatched || e.allow(ctx, "notice:contact:"+contact.ID, LimitRejectNoticesPerContact, time.Hour)
	if notify {
		subject := "Reply not relayed"
		body := "A reply to " + reverse + " from " + hashed + " was not relayed: " + v.Reason + "."
		if err := e.systemMessage(ctx, a.ID, subject, body, in.Source); err != nil {
			e.d.Logger.Error("mail: system message", "err", err)
		}
	} else {
		e.d.Logger.Info("mail: reply refused, notice suppressed", "contact", contact.ID, "reason", v.Reason)
	}
	if v.EnvelopeMatched && in.Source == model.SourceSMTP {
		return Reject550, replyNotAuth, nil
	}
	return Accept, "discarded", nil
}

// denyRelay is the refusal of an initiation that failed authorization:
// 550 on the native path, where the sending server relays the failure to
// the real owner, and 250 with a discard everywhere else (section 7.8,
// "Worker path returns 200 and discards").
func denyRelay(in Inbound) (Decision, string) {
	if in.Source == model.SourceSMTP {
		return Reject550, replyNotAuth
	}
	return Accept, "discarded"
}

// relay rebuilds an authorized reply or initiation and queues it. It
// returns the outbox id and the new Message-ID.
func (e *Engine) relay(ctx context.Context, raw []byte, a *model.Alias, dom *model.Domain, contact *model.Contact, dests []model.Destination, kind, source string) (string, string, error) {
	if e.d.Outbox == nil {
		return "", "", errors.New("mail: no outbox configured")
	}
	contacts, err := store.ListContactsByAlias(ctx, e.d.Store.DB, a.ID)
	if err != nil {
		return "", "", err
	}
	tokens := map[string]string{}
	for _, c := range contacts {
		tokens[c.ReverseToken] = c.Address
	}
	now := e.now()
	built, msgID, err := BuildReply(ReplyBuildInput{
		Raw: raw, FromName: e.fromName(ctx, a), AliasAddress: a.Address, To: contact.Address,
		TokenContacts: tokens, Destinations: verifiedDestinationAddresses(dests), MessageIDDomain: dom.Name, Now: now,
	})
	if err != nil {
		return "", "", err
	}
	return e.queueOutbound(ctx, built, msgID, a, dom, contact, []string{contact.Address}, kind, source, "")
}

// fromName is the alias display name (S class) or its local part.
func (e *Engine) fromName(ctx context.Context, a *model.Alias) string {
	_ = ctx
	if len(a.FromNameSenc) > 0 {
		if pt, err := e.d.Crypto.DecS("alias", a.ID, "from_name_senc", a.FromNameSenc); err == nil && len(pt) > 0 {
			return string(pt)
		}
	}
	return a.LocalPart
}

// queueOutbound stores the out message and enqueues it. rcpts are the
// envelope recipients. inReplyTo is the original message id header (for
// threading in the row).
func (e *Engine) queueOutbound(ctx context.Context, built []byte, msgID string, a *model.Alias, dom *model.Domain, contact *model.Contact, rcpts []string, kind, source, inReplyTo string) (string, string, error) {
	if e.d.Outbox == nil {
		return "", "", errors.New("mail: no outbox configured")
	}
	parsed, _ := ParseMessageText(built)
	subject, snippet := "", ""
	if parsed != nil {
		subject, _ = parsed.Header.Subject()
		snippet = Snippet(parsed.Text, parsed.HTML)
	}
	now := e.now()
	msg := &model.Message{
		ID: ids.New(), AliasID: a.ID, Channel: model.ChannelEmail, Direction: model.DirectionOut, Status: model.MessageQueued,
		MessageIDHdr: strings.Trim(msgID, "<>"), InReplyTo: inReplyTo, Size: int64(len(built)), Read: true, Source: source, ReceivedAt: now.Unix(),
	}
	if contact != nil {
		msg.ContactID = contact.ID
	}
	if parsed != nil {
		msg.HasAttachments = len(parsed.Attachments) > 0
	}
	item := egress.Item{
		Kind: kind, MessageID: msg.ID, AliasID: a.ID,
		Envelope: egress.Envelope{From: alias.VERPAddress(alias.VERPPlaceholderID, dom.Name), To: rcpts},
		Raw:      built, Sign: true,
	}
	// With a transactional queue the out row, the counters and the outbox
	// row commit together, so a failed enqueue leaves nothing behind and a
	// retry by the sending server cannot pile up failed rows.
	txq, transactional := e.d.Outbox.(egress.TxQueue)
	var id string
	err := e.d.Store.Tx(ctx, func(tx *sql.Tx) error {
		if err := e.storeMessage(ctx, tx, msg, subject, snippet, built); err != nil {
			return err
		}
		if contact != nil {
			if err := store.BumpContactOut(ctx, tx, contact.ID, now.Unix()); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE alias SET last_outbound_at=? WHERE id=?`, now.Unix(), a.ID); err != nil {
			return err
		}
		if transactional {
			var err error
			if id, err = txq.EnqueueTx(ctx, tx, item); err != nil {
				return fmt.Errorf("mail: enqueue: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return "", "", err
	}
	if transactional {
		txq.Kick()
		return id, msg.ID, nil
	}
	id, err = e.d.Outbox.Enqueue(ctx, item)
	if err != nil {
		_ = store.SetMessageStatus(ctx, e.d.Store.DB, msg.ID, model.MessageFailed, "enqueue: "+err.Error(), 0)
		return "", "", fmt.Errorf("mail: enqueue: %w", err)
	}
	return id, msg.ID, nil
}

// tryInitiate handles <alias local>+<someone>=<their.domain>@domain from a
// verified destination: rules 2 to 4 must hold, then the contact is found
// or created and the message relayed like a reply. handled is false when the
// sender is not a destination, so the message is ordinary inbound.
func (e *Engine) tryInitiate(ctx context.Context, in Inbound, t Target, h textproto.Header, auth mailauth.Result) (Decision, string, bool) {
	dests, err := store.ListDestinations(ctx, e.d.Store.DB)
	if err != nil {
		return Accept, "", false
	}
	_, deleted, _, err := identityState(ctx, e.d.Store.DB, t.Alias.IdentityID)
	if err != nil {
		return Accept, "", false
	}
	probe := &model.Contact{Status: model.ContactApproved}
	v := AuthorizeReply(ReplyAuthInput{
		Contact: probe, Alias: t.Alias, IdentityDeleted: deleted, FromHeaders: h.Values("From"),
		EnvelopeFrom: in.EnvelopeFrom, Recipient: t.Address, ToHeaders: h.Values("To"), CcHeaders: h.Values("Cc"),
		Destinations: dests, Auth: auth,
		CountersAllow: func() bool { return e.outboundAllowed(ctx, t.Alias.ID) },
	})
	if !v.EnvelopeMatched {
		return Accept, "", false
	}
	target := NormalizeAddress(t.InitiateTo)
	if !v.OK || target == "" {
		reason := v.Reason
		if target == "" {
			reason = "invalid recipient in the extension"
		}
		e.audit(ctx, "smtp:"+in.RemoteIP, "reply_rejected", fmt.Sprintf("initiate rule %d: %s", v.Rule, reason))
		_ = e.systemMessage(ctx, t.Alias.ID, "Message not relayed", "A message from "+HashedAddress(in.EnvelopeFrom)+" to "+HashedAddress(target)+" via "+t.Alias.Address+" was not relayed: "+reason+".", in.Source)
		dec, text := denyRelay(in)
		return dec, text, true
	}
	var contact *model.Contact
	err = e.d.Store.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		contact, err = e.upsertContact(ctx, tx, t.Alias.ID, target, "", e.now().Unix())
		if err != nil {
			return err
		}
		if contact.Status == model.ContactPending {
			contact.Status = model.ContactApproved
			return store.SetContactStatus(ctx, tx, contact.ID, contact.Status)
		}
		return nil
	})
	if err != nil {
		return TempFail451, replyTryLater, true
	}
	if contact.Status == model.ContactBlocked {
		dec, text := denyRelay(in)
		return dec, text, true
	}
	if _, msgID, err := e.relay(ctx, in.Raw, t.Alias, t.Domain, contact, dests, model.OutboxSend, in.Source); err != nil {
		e.d.Logger.Error("mail: relay initiate", "err", err)
		return TempFail451, replyTryLater, true
	} else {
		return Accept, "relayed as " + msgID, true
	}
}
