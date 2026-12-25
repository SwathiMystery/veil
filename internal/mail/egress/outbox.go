package egress

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/SwathiMystery/veil/internal/alias"
	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
)

// Crypter is the subset of *vault.Vault the outbox needs: S class for the
// queued bytes and relay password, and Enc (V or M by lock state) for the
// subject and snippet of the system messages it writes to the inbox.
type Crypter interface {
	EncS(table, id, col string, pt []byte) ([]byte, error)
	DecS(table, id, col string, blob []byte) ([]byte, error)
	Enc(table, id, col string, pt []byte) ([]byte, error)
}

// Signer DKIM signs an outbound message at send time. domain is the domain
// part of the envelope From (the VERP address), which is the alias domain.
// Implementations look up the selector and the S class key themselves and
// return raw unchanged when the domain has no key. The mail/dkim package of
// the mail core step provides one.
type Signer interface {
	Sign(ctx context.Context, domain string, raw []byte) ([]byte, error)
}

// RelaySigner is implemented by senders that report whether the relay signs
// for the domain (relay_signs=1); the outbox then skips its own signature.
type RelaySigner interface {
	Signs() bool
}

// Signs reports relay_signs for the relay sender.
func (r *Relay) Signs() bool { return r.cfg.Signs }

// Default worker tuning.
const (
	DefaultInterval   = 30 * time.Second
	DefaultBatch      = 20
	HardBounceLimit   = 3
	DefaultTestFrom   = "noreply"
	systemFromDisplay = "veil"
)

// Options configure the outbox worker.
type Options struct {
	Store  *store.Store
	Crypto Crypter
	// Signer is optional; without it nothing is DKIM signed by veil.
	Signer Signer
	// Sender, when set, delivers every row (tests, or a fixed relay).
	// Otherwise SenderFunc builds one per run from the settings table.
	Sender Sender
	// SenderFunc returns the sender for the current settings. It may return
	// ErrNoEgress (wrapped), which parks the queue until egress is set up.
	// The default reads the relay settings and secret through LoadRelayConfig.
	SenderFunc func(ctx context.Context) (Sender, error)
	// Hostname is the EHLO name for the relay, usually smtp_hostname.
	Hostname string
	Logger   *slog.Logger
	// Interval between queue scans; 0 means DefaultInterval.
	Interval time.Duration
	// Batch is the number of rows claimed per scan; 0 means DefaultBatch.
	Batch int
	// Now is the clock, for tests.
	Now func() time.Time
	// Audit, when set, receives audit events (actor "system").
	Audit func(ctx context.Context, actor, event, detail string)
}

// Outbox is the single sender goroutine of section 7.5 plus the queue API
// behind GET /v1/outbox, retry, delete and POST /v1/egress/test. It
// implements Queue.
type Outbox struct {
	opts Options
	log  *slog.Logger
	kick chan struct{}

	mu       sync.Mutex
	inFlight bool
	// parked is true while the sender factory reports ErrNoEgress, so the
	// condition is logged once per transition instead of on every scan.
	parked bool
}

var (
	_ Queue   = (*Outbox)(nil)
	_ TxQueue = (*Outbox)(nil)
)

// New validates the options and returns a worker that is not yet running.
func New(opts Options) (*Outbox, error) {
	if opts.Store == nil {
		return nil, errors.New("egress: Options.Store is required")
	}
	if opts.Crypto == nil {
		return nil, errors.New("egress: Options.Crypto is required")
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Interval <= 0 {
		opts.Interval = DefaultInterval
	}
	if opts.Batch <= 0 {
		opts.Batch = DefaultBatch
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	o := &Outbox{opts: opts, log: opts.Logger.With("component", "outbox"), kick: make(chan struct{}, 1)}
	if o.opts.SenderFunc == nil {
		o.opts.SenderFunc = func(ctx context.Context) (Sender, error) {
			cfg, err := LoadRelayConfig(ctx, o.opts.Store.DB, o.opts.Crypto, o.opts.Hostname)
			if err != nil {
				return nil, err
			}
			return NewRelay(cfg)
		}
	}
	return o, nil
}

// Enqueue stores it as a queued row and returns the outbox id. When
// it.Envelope.From is empty and AliasID is set, the VERP address
// b+<id>@<alias domain> is used. The From domain must be a managed domain
// (422 invalid otherwise). Raw is encrypted S class.
func (o *Outbox) Enqueue(ctx context.Context, it Item) (string, error) {
	id, err := o.EnqueueTx(ctx, o.opts.Store.DB, it)
	if err != nil {
		return "", err
	}
	o.Kick()
	return id, nil
}

// EnqueueTx is Enqueue through q (a *sql.Tx or the DB) without the Kick, so
// the caller can commit the row with its own writes and call Kick after.
func (o *Outbox) EnqueueTx(ctx context.Context, q store.Querier, it Item) (string, error) {
	switch it.Kind {
	case model.OutboxForward, model.OutboxReply, model.OutboxSend, model.OutboxVerify, model.OutboxSystem:
	default:
		return "", model.Invalid(map[string]string{"kind": "unknown outbox kind"})
	}
	if len(it.Raw) == 0 {
		return "", model.Invalid(map[string]string{"raw": "empty message"})
	}
	if len(it.Envelope.To) == 0 {
		return "", model.Invalid(map[string]string{"to": "at least one recipient is required"})
	}
	for _, to := range it.Envelope.To {
		if _, _, ok := alias.SplitAddress(to); !ok {
			return "", model.Invalid(map[string]string{"to": "invalid address " + to})
		}
	}
	id := ids.New()
	// The mail core does not know the outbox id when it builds the
	// envelope, so it leaves alias.VERPPlaceholderID in the bounce address;
	// MAIL FROM becomes b+<outbox_id>@domain here.
	from := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(it.Envelope.From, alias.VERPPlaceholderID, id)))
	if from == "" {
		if it.AliasID == "" {
			return "", model.Invalid(map[string]string{"from": "envelope from or alias_id is required"})
		}
		info, err := store.AliasEgressInfoByID(ctx, q, it.AliasID)
		if err != nil {
			if store.IsNoRows(err) {
				return "", model.NotFound("alias")
			}
			return "", err
		}
		from = alias.VERPAddress(id, info.DomainName)
	}
	_, dom, ok := alias.SplitAddress(from)
	if !ok {
		return "", model.Invalid(map[string]string{"from": "invalid address"})
	}
	exists, err := store.DomainExists(ctx, q, dom)
	if err != nil {
		return "", err
	}
	if !exists {
		return "", model.Invalid(map[string]string{"from": "domain " + dom + " is not managed by this instance"})
	}
	enc, err := o.opts.Crypto.EncS("outbox", id, "raw_senc", it.Raw)
	if err != nil {
		return "", fmt.Errorf("egress: encrypt queued message: %w", err)
	}
	now := o.opts.Now().Unix()
	row := &model.Outbox{
		ID:            id,
		MessageID:     it.MessageID,
		AliasID:       it.AliasID,
		DestinationID: it.DestinationID,
		Kind:          it.Kind,
		EnvelopeFrom:  from,
		EnvelopeTo:    store.EncodeEnvelopeTo(it.Envelope.To),
		RawSenc:       enc,
		NextAttemptAt: now,
		Status:        model.OutboxQueued,
		CreatedAt:     now,
	}
	if err := store.InsertOutbox(ctx, q, row); err != nil {
		return "", err
	}
	return id, nil
}

// Kick asks the running worker to scan the queue now.
func (o *Outbox) Kick() {
	select {
	case o.kick <- struct{}{}:
	default:
	}
}

// Run is the sender goroutine: it returns rows stuck in sending to the
// queue, then drains due rows every Interval or on Kick until ctx ends.
func (o *Outbox) Run(ctx context.Context) error {
	if n, err := store.ResetSendingOutbox(ctx, o.opts.Store.DB, o.opts.Now().Unix()); err != nil {
		o.log.Error("reset sending rows", "err", err)
	} else if n > 0 {
		o.log.Info("requeued rows left in sending", "rows", n)
	}
	t := time.NewTicker(o.opts.Interval)
	defer t.Stop()
	o.drain(ctx)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			o.drain(ctx)
		case <-o.kick:
			o.drain(ctx)
		}
	}
}

// drain runs RunOnce until a scan claims nothing or ctx ends.
func (o *Outbox) drain(ctx context.Context) {
	for {
		n, err := o.RunOnce(ctx)
		if err != nil {
			if ctx.Err() == nil {
				o.log.Error("outbox scan", "err", err)
			}
			return
		}
		if n < o.opts.Batch || ctx.Err() != nil {
			return
		}
	}
}

// RunOnce claims one batch of due rows and delivers them. It returns how
// many rows it claimed. Concurrent calls are serialized: a second caller
// returns 0 immediately.
func (o *Outbox) RunOnce(ctx context.Context) (int, error) {
	o.mu.Lock()
	if o.inFlight {
		o.mu.Unlock()
		return 0, nil
	}
	o.inFlight = true
	o.mu.Unlock()
	defer func() {
		o.mu.Lock()
		o.inFlight = false
		o.mu.Unlock()
	}()

	// Egress not configured: leave the queue untouched so nothing burns its
	// retry budget while the user sets up delivery (section 7.5). The rows
	// stay queued and due; the first scan after the settings change sends
	// them.
	sender, senderErr := o.sender(ctx)
	if errors.Is(senderErr, ErrNoEgress) {
		o.setParked(true)
		o.markParked(ctx, senderErr)
		return 0, nil
	}
	o.setParked(false)
	now := o.opts.Now()
	rows, err := o.opts.Store.ClaimOutbox(ctx, now.Unix(), o.opts.Batch)
	if err != nil {
		return 0, err
	}
	if len(rows) == 0 {
		return 0, nil
	}
	for i := range rows {
		if ctx.Err() != nil {
			o.putBack(&rows[i])
			continue
		}
		o.deliverSafely(ctx, &rows[i], sender, senderErr)
	}
	return len(rows), nil
}

// markParked writes the reason onto the due rows (last_error, shown in the
// outbox view) without counting an attempt, so the user sees why mail
// waits. Rows that already carry the text are left alone.
func (o *Outbox) markParked(ctx context.Context, cause error) {
	if err := store.MarkOutboxWaiting(ctx, o.opts.Store.DB, o.opts.Now().Unix(), cause.Error()); err != nil {
		o.log.Warn("mark parked rows", "err", err)
	}
}

// setParked records the parked state and logs the transitions.
func (o *Outbox) setParked(parked bool) {
	o.mu.Lock()
	changed := o.parked != parked
	o.parked = parked
	o.mu.Unlock()
	if !changed {
		return
	}
	if parked {
		o.log.Warn("egress is not configured, queued mail waits")
	} else {
		o.log.Info("egress configured, resuming the queue")
	}
}

// putBack returns a claimed row to queued when the worker is shutting down
// mid batch: no attempt was made, so attempts and last_error are untouched
// and next_attempt_at keeps its value. The write uses a fresh short context
// because the worker's own context is already done.
func (o *Outbox) putBack(row *model.Outbox) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := store.RequeueOutboxUntouched(ctx, o.opts.Store.DB, row.ID); err != nil {
		// Run resets sending rows at the next start.
		o.log.Warn("put back claimed row", "outbox", row.ID, "err", err)
	}
}

// deliverSafely runs deliver with a recover: a panic in the signer or the
// SMTP client (untrusted relay responses) must not take the server down
// or leave the row in sending. The row is rescheduled as a temporary
// failure and the next row is processed.
func (o *Outbox) deliverSafely(ctx context.Context, row *model.Outbox, sender Sender, senderErr error) {
	defer func() {
		if r := recover(); r != nil {
			o.log.Error("outbox delivery panicked", "outbox", row.ID, "panic", fmt.Sprint(r))
			o.temporary(ctx, row, store.DecodeEnvelopeTo(row.EnvelopeTo), fmt.Errorf("delivery panicked: %v", r))
		}
	}()
	o.deliver(ctx, row, sender, senderErr)
}

// sender returns the fixed Sender or builds one from the settings.
func (o *Outbox) sender(ctx context.Context) (Sender, error) {
	if o.opts.Sender != nil {
		return o.opts.Sender, nil
	}
	return o.opts.SenderFunc(ctx)
}

// Sender exposes the configured sender (the doctor uses Relay.Test).
func (o *Outbox) Sender(ctx context.Context) (Sender, error) { return o.sender(ctx) }

// deliver sends one claimed row and records the outcome.
func (o *Outbox) deliver(ctx context.Context, row *model.Outbox, sender Sender, senderErr error) {
	to := store.DecodeEnvelopeTo(row.EnvelopeTo)
	if senderErr != nil {
		o.temporary(ctx, row, to, senderErr)
		return
	}
	raw, err := o.opts.Crypto.DecS("outbox", row.ID, "raw_senc", row.RawSenc)
	if err != nil {
		o.permanent(ctx, row, to, fmt.Errorf("queued message cannot be read: %w", err))
		return
	}
	if o.opts.Signer != nil && !relaySigns(sender) {
		_, dom, _ := alias.SplitAddress(row.EnvelopeFrom)
		signed, err := o.opts.Signer.Sign(ctx, dom, raw)
		if err != nil {
			o.temporary(ctx, row, to, fmt.Errorf("dkim sign: %w", err))
			return
		}
		raw = signed
	}
	sendCtx, cancel := context.WithTimeout(ctx, DefaultTimeout)
	permanent, err := sender.Send(sendCtx, Envelope{From: row.EnvelopeFrom, To: to}, raw)
	cancel()
	switch {
	case err == nil:
		o.sent(ctx, row)
	case permanent:
		o.permanent(ctx, row, to, err)
	default:
		o.temporary(ctx, row, to, err)
	}
}

func relaySigns(s Sender) bool {
	if rs, ok := s.(RelaySigner); ok {
		return rs.Signs()
	}
	return false
}

// recordCtx is the context for writing a delivery outcome: the outcome has
// already happened at the relay, so a shutdown of the worker must not stop
// it from being recorded (an unrecorded success would be sent twice after
// the restart). The write gets its own short budget.
func (o *Outbox) recordCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
}

func (o *Outbox) sent(ctx context.Context, row *model.Outbox) {
	ctx, cancel := o.recordCtx(ctx)
	defer cancel()
	now := o.opts.Now().Unix()
	err := o.tx(ctx, func(q store.Querier) error {
		if err := store.MarkOutboxSent(ctx, q, row.ID, now); err != nil {
			return err
		}
		status := model.MessageSent
		if row.Kind == model.OutboxForward {
			status = model.MessageForwarded
		}
		if err := store.SetMessageDelivery(ctx, q, row.MessageID, status, "", now); err != nil {
			return err
		}
		if err := store.BumpAliasOutbound(ctx, q, row.AliasID, row.Kind, now); err != nil {
			return err
		}
		// keep_copy = 0: the forwarded body is not kept once it has left
		// (section 7.6 step 7); the message row stays for the counters.
		if row.Kind == model.OutboxForward && row.MessageID != "" && row.AliasID != "" {
			keep, err := aliasKeepsCopy(ctx, q, row.AliasID)
			if err != nil {
				return err
			}
			if !keep {
				return store.DeleteMessageBlob(ctx, q, row.MessageID)
			}
		}
		return nil
	})
	if err != nil {
		o.log.Error("record sent", "outbox", row.ID, "err", err)
		return
	}
	o.log.Info("delivered", "outbox", row.ID, "kind", row.Kind, "attempts", row.Attempts+1)
}

// aliasKeepsCopy reads alias.keep_copy. A vanished alias keeps the blob;
// the purge path removes it with the rest of the row.
func aliasKeepsCopy(ctx context.Context, q store.Querier, aliasID string) (bool, error) {
	var keep int
	if err := q.QueryRowContext(ctx, `SELECT keep_copy FROM alias WHERE id = ?`, aliasID).Scan(&keep); err != nil {
		if store.IsNoRows(err) {
			return true, nil
		}
		return false, fmt.Errorf("egress: alias keep_copy: %w", err)
	}
	return keep != 0, nil
}

func (o *Outbox) temporary(ctx context.Context, row *model.Outbox, to []string, cause error) {
	ctx, cancel := o.recordCtx(ctx)
	defer cancel()
	now := o.opts.Now()
	attempts := int(row.Attempts) + 1
	next, ok := NextAttempt(attempts, now)
	if !ok {
		o.permanent(ctx, row, to, fmt.Errorf("gave up after %d attempts: %w", attempts, cause))
		return
	}
	if err := store.RescheduleOutbox(ctx, o.opts.Store.DB, row.ID, next.Unix(), cause.Error()); err != nil {
		o.log.Error("reschedule", "outbox", row.ID, "err", err)
		return
	}
	o.log.Warn("delivery deferred", "outbox", row.ID, "attempt", attempts, "next", next.Unix(), "err", cause)
}

func (o *Outbox) permanent(ctx context.Context, row *model.Outbox, to []string, cause error) {
	ctx, cancel := o.recordCtx(ctx)
	defer cancel()
	now := o.opts.Now().Unix()
	reason := cause.Error()
	err := o.tx(ctx, func(q store.Querier) error {
		if err := store.FailOutbox(ctx, q, row.ID, now, reason); err != nil {
			return err
		}
		return store.SetMessageDelivery(ctx, q, row.MessageID, model.MessageFailed, reason, now)
	})
	if err != nil {
		o.log.Error("record failure", "outbox", row.ID, "err", err)
		return
	}
	o.log.Warn("delivery failed", "outbox", row.ID, "kind", row.Kind, "err", cause)
	subject := "Could not deliver to " + strings.Join(to, ", ")
	body := fmt.Sprintf("veil could not deliver a %s message to %s.\r\n\r\nReason: %s\r\n\r\nOutbox id: %s\r\n",
		row.Kind, strings.Join(to, ", "), reason, row.ID)
	o.systemMessage(ctx, row.AliasID, subject, body, nil)
	o.audit(ctx, "outbox_failed", "kind="+row.Kind+" outbox="+row.ID+" reason="+reason)
}

// tx runs fn in a write transaction with the Querier view of the *sql.Tx.
func (o *Outbox) tx(ctx context.Context, fn func(q store.Querier) error) error {
	return o.opts.Store.Tx(ctx, func(tx *sql.Tx) error { return fn(tx) })
}

// systemMessage writes a channel system row to the inbox (alias may be ""),
// with the subject and snippet encrypted through Crypto.Enc and, when raw is
// set, the raw bytes as the message blob. Failures are logged, never
// returned: a system note must not fail the delivery bookkeeping.
func (o *Outbox) systemMessage(ctx context.Context, aliasID, subject, body string, raw []byte) {
	id := ids.New()
	now := o.opts.Now()
	subjEnc, err := o.opts.Crypto.Enc("message", id, "subject_enc", []byte(subject))
	if err != nil {
		o.log.Warn("system message skipped", "err", err)
		return
	}
	snippet := body
	if len(snippet) > 200 {
		snippet = snippet[:200]
	}
	snipEnc, err := o.opts.Crypto.Enc("message", id, "snippet_enc", []byte(snippet))
	if err != nil {
		o.log.Warn("system message skipped", "err", err)
		return
	}
	if raw == nil {
		raw = []byte("From: " + systemFromDisplay + "\r\nSubject: " + sanitizeHeader(subject) +
			"\r\nDate: " + now.UTC().Format(time.RFC1123Z) +
			"\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + body)
	}
	rawEnc, err := o.opts.Crypto.Enc("message_blob", id, "raw_enc", raw)
	if err != nil {
		o.log.Warn("system message skipped", "err", err)
		return
	}
	m := &model.Message{
		ID:         id,
		AliasID:    aliasID,
		Channel:    model.ChannelSystem,
		Direction:  model.DirectionIn,
		Status:     model.MessageStored,
		SubjectEnc: subjEnc,
		SnippetEnc: snipEnc,
		Size:       int64(len(raw)),
		Source:     model.SourceSystem,
		ReceivedAt: now.Unix(),
	}
	if err := store.InsertEgressSystemMessage(ctx, o.opts.Store.DB, m, rawEnc); err != nil {
		o.log.Warn("system message skipped", "err", err)
	}
}

func (o *Outbox) audit(ctx context.Context, event, detail string) {
	if o.opts.Audit != nil {
		o.opts.Audit(ctx, "system", event, detail)
	}
}

// sanitizeHeader strips CR and LF from a header value.
func sanitizeHeader(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

// List returns GET /v1/outbox rows, optionally filtered by status.
func (o *Outbox) List(ctx context.Context, status string) ([]model.OutboxView, error) {
	switch status {
	case "", model.OutboxQueued, model.OutboxSending, model.OutboxSent, model.OutboxFailed, model.OutboxBounced:
	default:
		return nil, model.Invalid(map[string]string{"status": "unknown status"})
	}
	return store.OutboxViews(ctx, o.opts.Store.DB, status, 0)
}

// Get returns one outbox row (404 when missing).
func (o *Outbox) Get(ctx context.Context, id string) (*model.Outbox, error) {
	row, err := store.GetOutbox(ctx, o.opts.Store.DB, id)
	if err != nil {
		if store.IsNoRows(err) {
			return nil, model.NotFound("outbox entry")
		}
		return nil, err
	}
	return row, nil
}

// Retry puts a failed row back on the queue for an immediate attempt
// (POST /v1/outbox/{id}/retry). Rows that are queued or sending are left
// alone; sent and bounced rows no longer hold their bytes and yield 409
// not_retryable.
func (o *Outbox) Retry(ctx context.Context, id string) error {
	row, err := o.Get(ctx, id)
	if err != nil {
		return err
	}
	switch row.Status {
	case model.OutboxQueued, model.OutboxSending:
		o.Kick()
		return nil
	case model.OutboxFailed:
		if len(row.RawSenc) == 0 {
			return model.Conflict("not_retryable", "The message bytes are no longer stored.")
		}
	default:
		return model.Conflict("not_retryable", "Only failed deliveries can be retried.")
	}
	now := o.opts.Now().Unix()
	err = o.tx(ctx, func(q store.Querier) error {
		if err := store.RequeueOutbox(ctx, q, id, now); err != nil {
			return err
		}
		status := model.MessageQueued
		if row.Kind == model.OutboxForward {
			status = model.MessageStored
		}
		return store.SetMessageDelivery(ctx, q, row.MessageID, status, "", now)
	})
	if err != nil {
		return err
	}
	o.Kick()
	return nil
}

// Delete removes a row (DELETE /v1/outbox/{id}). A message that was waiting
// on it is marked failed.
func (o *Outbox) Delete(ctx context.Context, id string) error {
	row, err := o.Get(ctx, id)
	if err != nil {
		return err
	}
	now := o.opts.Now().Unix()
	return o.tx(ctx, func(q store.Querier) error {
		if err := store.DeleteOutbox(ctx, q, id); err != nil {
			if store.IsNoRows(err) {
				return model.NotFound("outbox entry")
			}
			return err
		}
		if row.Status == model.OutboxQueued || row.Status == model.OutboxSending || row.Status == model.OutboxFailed {
			return store.SetMessageDelivery(ctx, q, row.MessageID, model.MessageFailed, "removed from outbox", now)
		}
		return nil
	})
}

// Backlog is the number of queued or sending rows (doctor).
func (o *Outbox) Backlog(ctx context.Context) (int, error) {
	return store.CountOutboxBacklog(ctx, o.opts.Store.DB)
}

// Test sends a short test message straight through the configured sender
// (POST /v1/egress/test). to must be a verified destination (422
// otherwise) and at least one domain must exist (409 no_domain). A sender
// failure is reported as ok=false with the detail; err is reserved for
// request and storage errors.
func (o *Outbox) Test(ctx context.Context, to string) (ok bool, detail string, err error) {
	to = strings.ToLower(strings.TrimSpace(to))
	if _, _, valid := alias.SplitAddress(to); !valid {
		return false, "", model.Invalid(map[string]string{"to": "invalid address"})
	}
	verified, err := store.IsVerifiedDestination(ctx, o.opts.Store.DB, to)
	if err != nil {
		return false, "", err
	}
	if !verified {
		return false, "", model.Invalid(map[string]string{"to": "not a verified destination"})
	}
	dom, err := store.FirstDomainName(ctx, o.opts.Store.DB)
	if err != nil {
		return false, "", err
	}
	if dom == "" {
		return false, "", model.Conflict("no_domain", "Add a domain before testing egress.")
	}
	sender, err := o.sender(ctx)
	if err != nil {
		if errors.Is(err, ErrNoEgress) {
			return false, err.Error(), nil
		}
		return false, "", err
	}
	now := o.opts.Now()
	id := ids.New()
	from := DefaultTestFrom + "@" + dom
	raw := []byte("From: " + systemFromDisplay + " <" + from + ">\r\n" +
		"To: <" + to + ">\r\n" +
		"Subject: veil egress test\r\n" +
		"Date: " + now.UTC().Format(time.RFC1123Z) + "\r\n" +
		"Message-ID: <" + id + "@" + dom + ">\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n\r\n" +
		"This is a test message from your veil instance. Egress is working.\r\n")
	env := Envelope{From: alias.VERPAddress(id, dom), To: []string{to}}
	if o.opts.Signer != nil && !relaySigns(sender) {
		signed, err := o.opts.Signer.Sign(ctx, dom, raw)
		if err != nil {
			return false, "dkim sign: " + err.Error(), nil
		}
		raw = signed
	}
	sendCtx, cancel := context.WithTimeout(ctx, DefaultTimeout)
	defer cancel()
	permanent, err := sender.Send(sendCtx, env, raw)
	if err != nil {
		kind := "temporary"
		if permanent {
			kind = "permanent"
		}
		return false, kind + " failure: " + err.Error(), nil
	}
	return true, "accepted by the relay for " + to, nil
}
