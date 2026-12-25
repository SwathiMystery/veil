package alias

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/SwathiMystery/veil/internal/backend"
	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
	"github.com/SwathiMystery/veil/internal/vault"
)

// Service is the alias, contact and request service behind httpapi.Alias
// (section 6, aliases, contacts, requests). It owns alias rows, contact
// rows and the backend push; the mail core (internal/mail) forwards or
// discards held messages through HeldReleaser when a contact is approved or
// blocked.

// Crypter is the subset of *vault.Vault the service needs.
type Crypter interface {
	Enc(table, id, col string, pt []byte) ([]byte, error)
	Dec(table, id, col string, blob []byte) ([]byte, error)
	EncS(table, id, col string, pt []byte) ([]byte, error)
	DecS(table, id, col string, blob []byte) ([]byte, error)
	Locked() bool
}

// SettingsReader reads one setting (httpapi.Settings satisfies it).
type SettingsReader interface {
	Get(ctx context.Context, key string) (string, error)
}

// Jobs enqueues retry jobs (httpapi.Jobs satisfies it).
type Jobs interface {
	Enqueue(ctx context.Context, kind string, payload any, runAt int64) (string, error)
}

// uniqueJobs is the optional dedupe form of Jobs (*jobs.Runner has it): a
// sync job is queued at most once per alias.
type uniqueJobs interface {
	EnqueueUnique(ctx context.Context, kind string, payload any, runAt int64) (string, bool, error)
}

// HeldReleaser is implemented by *mail.Engine: approve forwards a contact's
// held messages, block discards them. ReleaseHeld returns vault.ErrLocked
// when the message bodies cannot be read yet; the contact stays approved
// and ReleaseApproved forwards its messages once the vault is unlocked.
type HeldReleaser interface {
	ReleaseHeld(ctx context.Context, contactID string) error
	DiscardHeld(ctx context.Context, contactID string) error
	// ReleaseApproved forwards held messages whose contact is already
	// approved (approved while the vault was locked). It returns how many
	// messages it released.
	ReleaseApproved(ctx context.Context) (int, error)
}

// Auditor writes audit rows (httpapi.Audit satisfies it).
type Auditor interface {
	Log(ctx context.Context, actor, event, detail string)
}

// Deps wires a Service. Store and Crypto are required; the rest may be nil
// (no backend push, no jobs, no release, stdlib generator).
type Deps struct {
	Store    *store.Store
	Crypto   Crypter
	Backends *backend.Registry
	Jobs     Jobs
	Settings SettingsReader
	Held     HeldReleaser
	Gen      Generator
	Audit    Auditor
	Logger   *slog.Logger
	Now      func() time.Time
}

// Service implements httpapi.Alias.
type Service struct {
	d Deps
}

// Soft deleted aliases are purged after this long (section 11, Trash).
const PurgeAfter = 30 * 24 * time.Hour

// NewService builds the service.
func NewService(d Deps) (*Service, error) {
	if d.Store == nil || d.Crypto == nil {
		return nil, errors.New("alias: store and crypto are required")
	}
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Gen == nil {
		d.Gen = defaultGenerator{}
	}
	return &Service{d: d}, nil
}

func (s *Service) now() int64 { return s.d.Now().Unix() }

func (s *Service) setting(ctx context.Context, key, def string) string {
	if s.d.Settings == nil {
		return def
	}
	v, err := s.d.Settings.Get(ctx, key)
	if err != nil || v == "" {
		return def
	}
	return v
}

func (s *Service) audit(ctx context.Context, event, detail string) {
	if s.d.Audit != nil {
		s.d.Audit.Log(ctx, "system", event, detail)
	}
}

// Private reads of rows owned by other steps.

func (s *Service) domain(ctx context.Context, q store.Querier, id string) (*model.Domain, error) {
	var d model.Domain
	var regex sql.NullString
	err := q.QueryRowContext(ctx, `SELECT id, name, reply_domain, backend, catch_all, catch_all_regex, dkim_selector, dkim_priv_senc FROM domain WHERE id=?`, id).
		Scan(&d.ID, &d.Name, &d.ReplyDomain, &d.Backend, &d.CatchAll, &regex, &nullStr{&d.DKIMSelector}, &d.DKIMPrivSenc)
	if err != nil {
		return nil, err
	}
	d.CatchAllRegex = store.Str(regex)
	return &d, nil
}

// nullStr scans a nullable TEXT into a string.
type nullStr struct{ s *string }

func (n *nullStr) Scan(v any) error {
	switch t := v.(type) {
	case nil:
		*n.s = ""
	case string:
		*n.s = t
	case []byte:
		*n.s = string(t)
	default:
		*n.s = fmt.Sprint(t)
	}
	return nil
}

// destination loads the full row: the Cloudflare rules backend needs
// cf_verified_at as well as verified_at, so a partial scan would make it
// refuse every rule as destination_unverified.
func (s *Service) destination(ctx context.Context, q store.Querier, id string) (*model.Destination, error) {
	return store.GetDestination(ctx, q, id)
}

func (s *Service) identityState(ctx context.Context, q store.Querier, id string) (exists, deleted bool, err error) {
	var deletedAt sql.NullInt64
	err = q.QueryRowContext(ctx, `SELECT deleted_at FROM identity WHERE id=?`, id).Scan(&deletedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	return true, deletedAt.Valid && deletedAt.Int64 != 0, nil
}

// view renders the API shape; from_name is S class so it reads while
// locked.
func (s *Service) view(a *model.Alias) *model.AliasView {
	v := &model.AliasView{
		ID: a.ID, IdentityID: a.IdentityID, Address: a.Address, Format: a.Format, Status: a.Status, Policy: a.Policy,
		Forward: a.Forward, KeepCopy: a.KeepCopy, AllowExtensions: a.AllowExtensions, DestinationID: a.DestinationID,
		Counters:      model.AliasCounters{Forwarded: a.NForwarded, Blocked: a.NBlocked, Held: a.NHeld, Replied: a.NReplied, Sent: a.NSent},
		LastInboundAt: a.LastInboundAt, LastOutboundAt: a.LastOutboundAt,
		Backend:   model.AliasBackendState{SyncedAt: a.BackendSyncedAt, Error: a.BackendError, CFRuleID: a.CFRuleID},
		DeletedAt: a.DeletedAt,
	}
	if len(a.FromNameSenc) > 0 {
		if pt, err := s.d.Crypto.DecS("alias", a.ID, "from_name_senc", a.FromNameSenc); err == nil {
			v.FromName = string(pt)
		}
	}
	return v
}

func (s *Service) get(ctx context.Context, id string) (*model.Alias, error) {
	a, err := store.GetAlias(ctx, s.d.Store.DB, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, model.NotFound("alias")
		}
		return nil, err
	}
	return a, nil
}

// List implements httpapi.Alias.
func (s *Service) List(ctx context.Context, q model.AliasQuery) ([]model.AliasView, error) {
	rows, err := store.ListAliases(ctx, s.d.Store.DB, q.IdentityID, q.Status, q.DomainID)
	if err != nil {
		return nil, err
	}
	out := make([]model.AliasView, 0, len(rows))
	for i := range rows {
		out = append(out, *s.view(&rows[i]))
	}
	return out, nil
}

// Get implements httpapi.Alias.
func (s *Service) Get(ctx context.Context, id string) (*model.AliasView, error) {
	a, err := s.get(ctx, id)
	if err != nil {
		return nil, err
	}
	return s.view(a), nil
}

// Create implements httpapi.Alias (POST /v1/aliases).
func (s *Service) Create(ctx context.Context, req model.AliasCreate) (*model.AliasView, error) {
	fields := map[string]string{}
	if req.IdentityID == "" {
		fields["identity_id"] = "required"
	}
	// Domain and destination: the request, else the configured or derived
	// defaults (defaults.go).
	var dom *model.Domain
	var dest *model.Destination
	var err error
	if req.DomainID != "" {
		dom, err = s.domain(ctx, s.d.Store.DB, req.DomainID)
		if err != nil {
			fields["domain_id"] = "unknown domain"
		}
	} else {
		dom, err = DefaultDomain(ctx, s.d.Store.DB, s.setting(ctx, model.SettingDefaultDomainID, ""))
		if errors.Is(err, sql.ErrNoRows) {
			fields["domain_id"] = "no default domain is configured"
		} else if err != nil {
			return nil, err
		}
	}
	if req.DestinationID != "" {
		dest, err = s.destination(ctx, s.d.Store.DB, req.DestinationID)
		if err != nil {
			fields["destination_id"] = "unknown destination"
		}
	} else {
		dest, err = DefaultDestination(ctx, s.d.Store.DB, s.setting(ctx, model.SettingDefaultDestinationID, ""))
		if errors.Is(err, sql.ErrNoRows) {
			fields["destination_id"] = "no default destination is configured"
		} else if err != nil {
			return nil, err
		}
	}
	format := req.Format
	if format == "" {
		format = s.setting(ctx, model.SettingDefaultAliasFormat, model.AliasFormatWords)
	}
	if req.LocalPart != "" {
		format = model.AliasFormatCustom
	}
	if !ValidFormat(format) {
		fields["format"] = "unknown format"
	}
	if format == model.AliasFormatCustom && req.LocalPart == "" {
		fields["local_part"] = "required for the custom format"
	}
	policy := req.Policy
	if policy == "" {
		policy = s.setting(ctx, model.SettingDefaultPolicy, model.PolicyUnrestricted)
	}
	if !ValidPolicy(Policy(policy)) {
		fields["policy"] = "unknown policy"
	}
	if len(fields) > 0 {
		return nil, model.Invalid(fields)
	}
	forward := s.setting(ctx, model.SettingDefaultForward, "1") != "0"
	if req.Forward != nil {
		forward = *req.Forward
	}
	keepCopy := s.setting(ctx, model.SettingDefaultKeepCopy, "1") != "0"

	exists, deleted, err := s.identityState(ctx, s.d.Store.DB, req.IdentityID)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, model.NotFound("identity")
	}
	if deleted {
		return nil, model.Conflict("identity_deleted", "The identity is in the trash.")
	}
	if existing, err := store.GetAliasByIdentity(ctx, s.d.Store.DB, req.IdentityID); err == nil && existing.Status != model.AliasDeleted {
		return nil, model.Conflict("alias_exists", "The identity already has an alias.")
	}
	if dest.VerifiedAt == 0 {
		return nil, model.Conflict("destination_unverified", "Verify the destination before using it.")
	}
	if dom.Backend == model.BackendCloudflareRules && req.Forward != nil && !*req.Forward {
		return nil, model.Invalid(map[string]string{"forward": "cloudflare_rules domains always forward"})
	}
	if s.d.Backends != nil {
		if b, err := s.d.Backends.Get(dom.Backend); err == nil {
			if max := b.Caps().MaxAliases; max > 0 {
				n, err := store.CountAliasesByDomain(ctx, s.d.Store.DB, dom.ID)
				if err != nil {
					return nil, err
				}
				if n >= max {
					return nil, model.Conflict("alias_limit", fmt.Sprintf("The domain already has %d aliases, the backend limit.", max))
				}
			}
		}
	}

	now := s.now()
	a := &model.Alias{
		ID: ids.New(), IdentityID: req.IdentityID, DomainID: dom.ID, Format: format, Status: model.AliasActive, Policy: policy,
		Forward: forward, KeepCopy: keepCopy, AllowExtensions: true, DestinationID: dest.ID, CreatedAt: now, UpdatedAt: now,
	}
	local, err := s.pickLocalPart(ctx, dom, format, req.LocalPart, "")
	if err != nil {
		return nil, err
	}
	a.LocalPart, a.Address = local, local+"@"+dom.Name
	if err := s.d.Store.Tx(ctx, func(tx *sql.Tx) error {
		if err := Reissue(mustBurned(ctx, tx, a.Address), false); err != nil {
			return model.Conflict("local_part_taken", "This address was used before and cannot be reissued.")
		}
		if err := store.InsertAlias(ctx, tx, a); err != nil {
			if store.IsUnique(err) {
				return model.Conflict("local_part_taken", "This local part is already in use.")
			}
			return err
		}
		return nil
	}); err != nil {
		return nil, err
	}
	s.audit(ctx, "alias_create", a.Address)
	_ = s.push(ctx, a, dom, dest, pushCreate, true)
	return s.view(a), nil
}

func mustBurned(ctx context.Context, q store.Querier, address string) bool {
	b, err := store.IsBurned(ctx, q, address)
	return err == nil && b
}

// pickLocalPart validates a custom local part or generates one that is
// free, retrying generated candidates on collisions.
func (s *Service) pickLocalPart(ctx context.Context, dom *model.Domain, format, custom, site string) (string, error) {
	if format == model.AliasFormatCustom {
		local := NormalizeLocalPart(custom)
		if err := ValidateLocalPart(local); err != nil {
			if errors.Is(err, ErrLocalReserved) {
				return "", model.Conflict("reserved_local_part", "This local part is reserved.")
			}
			return "", model.Invalid(map[string]string{"local_part": strings.TrimPrefix(err.Error(), "alias: ")})
		}
		free, err := s.free(ctx, local+"@"+dom.Name)
		if err != nil {
			return "", err
		}
		if !free {
			return "", model.Conflict("local_part_taken", "This local part is already in use.")
		}
		return local, nil
	}
	for i := 0; i < 20; i++ {
		local, err := s.d.Gen.LocalPart(format, site)
		if err != nil {
			return "", err
		}
		local = NormalizeLocalPart(local)
		if ValidateLocalPart(local) != nil {
			continue
		}
		free, err := s.free(ctx, local+"@"+dom.Name)
		if err != nil {
			return "", err
		}
		if free {
			return local, nil
		}
	}
	return "", model.Conflict("local_part_taken", "Could not find a free local part, try again.")
}

// free reports whether an address is neither taken nor burned.
func (s *Service) free(ctx context.Context, address string) (bool, error) {
	if _, err := store.GetAliasByAddress(ctx, s.d.Store.DB, address); err == nil {
		return false, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	burned, err := store.IsBurned(ctx, s.d.Store.DB, address)
	if err != nil {
		return false, err
	}
	return !burned, nil
}

type pushKind int

const (
	pushCreate pushKind = iota
	pushUpdate
	pushDelete
)

// push sends the alias to its backend and records the outcome on the row.
// On failure it returns the backend error; with requeue set it also queues
// one cf_sync_alias job for the alias (section 7.1), never more than one
// pending at a time. The job handler calls Sync, which pushes without
// requeueing and returns the error so the job runner applies its own
// backoff and attempt budget. Native domains have no backend work.
func (s *Service) push(ctx context.Context, a *model.Alias, dom *model.Domain, dest *model.Destination, kind pushKind, requeue bool) error {
	now := s.now()
	if s.d.Backends == nil || dom.Backend == model.BackendNativeSMTP {
		a.BackendSyncedAt, a.BackendError = now, ""
		_ = store.UpdateAlias(ctx, s.d.Store.DB, a)
		return nil
	}
	b, err := s.d.Backends.Get(dom.Backend)
	if err != nil {
		a.BackendError = err.Error()
		_ = store.UpdateAlias(ctx, s.d.Store.DB, a)
		return err
	}
	switch kind {
	case pushCreate:
		var ref string
		ref, err = b.CreateAlias(ctx, a, dest)
		if err == nil {
			a.CFRuleID = ref
		}
	case pushUpdate:
		if a.CFRuleID == "" {
			var ref string
			ref, err = b.CreateAlias(ctx, a, dest)
			if err == nil {
				a.CFRuleID = ref
			}
		} else {
			err = b.UpdateAlias(ctx, a, dest)
		}
	case pushDelete:
		err = b.DeleteAlias(ctx, a, false)
	}
	a.UpdatedAt = now
	if err != nil {
		a.BackendError = err.Error()
		s.d.Logger.Warn("alias: backend push failed", "alias", a.Address, "err", err)
		if requeue {
			s.enqueueSync(ctx, a.ID, now+60)
		}
	} else {
		a.BackendSyncedAt, a.BackendError = now, ""
	}
	if uerr := store.UpdateAlias(ctx, s.d.Store.DB, a); uerr != nil {
		s.d.Logger.Error("alias: record backend state", "err", uerr)
	}
	return err
}

// enqueueSync queues the cf_sync_alias job for one alias, deduplicated
// when the job runner supports it.
func (s *Service) enqueueSync(ctx context.Context, aliasID string, runAt int64) {
	if s.d.Jobs == nil {
		return
	}
	payload := map[string]string{"alias_id": aliasID}
	var err error
	if u, ok := s.d.Jobs.(uniqueJobs); ok {
		_, _, err = u.EnqueueUnique(ctx, model.JobCFSyncAlias, payload, runAt)
	} else {
		_, err = s.d.Jobs.Enqueue(ctx, model.JobCFSyncAlias, payload, runAt)
	}
	if err != nil {
		s.d.Logger.Error("alias: enqueue sync job", "err", err)
	}
}

// Update implements httpapi.Alias (PATCH /v1/aliases/{id}).
func (s *Service) Update(ctx context.Context, id string, patch model.AliasPatch) (*model.AliasView, error) {
	a, err := s.get(ctx, id)
	if err != nil {
		return nil, err
	}
	if a.Status == model.AliasDeleted {
		return nil, model.Conflict("alias_deleted", "The alias is deleted; restore it first.")
	}
	dom, err := s.domain(ctx, s.d.Store.DB, a.DomainID)
	if err != nil {
		return nil, model.NotFound("domain")
	}
	fields := map[string]string{}
	if patch.Status != nil {
		to := Status(*patch.Status)
		if !ValidPatchStatus(to) {
			fields["status"] = "must be active or disabled"
		} else if err := Transition(Status(a.Status), to); err != nil {
			return nil, model.Conflict("status_transition", strings.TrimPrefix(err.Error(), "alias: "))
		}
	}
	if patch.Policy != nil && !ValidPolicy(Policy(*patch.Policy)) {
		fields["policy"] = "unknown policy"
	}
	if patch.Forward != nil && dom.Backend == model.BackendCloudflareRules {
		fields["forward"] = "cloudflare_rules domains always forward"
	}
	var dest *model.Destination
	if patch.DestinationID != nil {
		dest, err = s.destination(ctx, s.d.Store.DB, *patch.DestinationID)
		if err != nil {
			fields["destination_id"] = "unknown destination"
		} else if dest.VerifiedAt == 0 {
			return nil, model.Conflict("destination_unverified", "Verify the destination before using it.")
		}
	}
	if len(fields) > 0 {
		return nil, model.Invalid(fields)
	}
	if patch.Status != nil {
		a.Status = *patch.Status
	}
	if patch.Policy != nil {
		a.Policy = *patch.Policy
	}
	if patch.Forward != nil {
		a.Forward = *patch.Forward
	}
	if patch.KeepCopy != nil {
		a.KeepCopy = *patch.KeepCopy
	}
	if patch.AllowExtensions != nil {
		a.AllowExtensions = *patch.AllowExtensions
	}
	if dest != nil {
		a.DestinationID = dest.ID
	} else {
		dest, _ = s.destination(ctx, s.d.Store.DB, a.DestinationID)
	}
	if patch.FromName != nil {
		name := strings.TrimSpace(strings.Map(func(r rune) rune {
			if r == '\r' || r == '\n' {
				return -1
			}
			return r
		}, *patch.FromName))
		if name == "" {
			a.FromNameSenc = nil
		} else {
			enc, err := s.d.Crypto.EncS("alias", a.ID, "from_name_senc", []byte(name))
			if err != nil {
				return nil, err
			}
			a.FromNameSenc = enc
		}
	}
	a.UpdatedAt = s.now()
	if err := store.UpdateAlias(ctx, s.d.Store.DB, a); err != nil {
		return nil, err
	}
	s.audit(ctx, "alias_update", a.Address)
	_ = s.push(ctx, a, dom, dest, pushUpdate, true)
	return s.view(a), nil
}

// Delete implements httpapi.Alias: soft delete, 550 at RCPT from now on,
// purge after PurgeAfter.
func (s *Service) Delete(ctx context.Context, id string) error {
	a, err := s.get(ctx, id)
	if err != nil {
		return err
	}
	if a.Status == model.AliasDeleted {
		return model.Conflict("status_transition", "The alias is already deleted.")
	}
	if err := Transition(Status(a.Status), StatusDeleted); err != nil {
		return model.Conflict("status_transition", strings.TrimPrefix(err.Error(), "alias: "))
	}
	now := s.now()
	a.Status = model.AliasDeleted
	a.DeletedAt = now
	a.PurgeAfter = s.d.Now().Add(PurgeAfter).Unix()
	a.UpdatedAt = now
	if err := store.UpdateAlias(ctx, s.d.Store.DB, a); err != nil {
		return err
	}
	s.audit(ctx, "alias_delete", a.Address)
	dom, err := s.domain(ctx, s.d.Store.DB, a.DomainID)
	if err == nil {
		_ = s.push(ctx, a, dom, nil, pushDelete, true)
	}
	return nil
}

// Restore implements httpapi.Alias: deleted back to active.
func (s *Service) Restore(ctx context.Context, id string) (*model.AliasView, error) {
	a, err := s.get(ctx, id)
	if err != nil {
		return nil, err
	}
	if a.Status != model.AliasDeleted {
		return nil, model.Conflict("status_transition", "Only a deleted alias can be restored.")
	}
	if err := Transition(Status(a.Status), StatusActive); err != nil {
		return nil, model.Conflict("status_transition", strings.TrimPrefix(err.Error(), "alias: "))
	}
	if burned, _ := store.IsBurned(ctx, s.d.Store.DB, a.Address); burned {
		return nil, model.Conflict("address_burned", "This address was purged and cannot come back.")
	}
	a.Status = model.AliasActive
	a.DeletedAt, a.PurgeAfter = 0, 0
	a.UpdatedAt = s.now()
	if err := store.UpdateAlias(ctx, s.d.Store.DB, a); err != nil {
		return nil, err
	}
	s.audit(ctx, "alias_restore", a.Address)
	dom, err := s.domain(ctx, s.d.Store.DB, a.DomainID)
	if err == nil {
		dest, _ := s.destination(ctx, s.d.Store.DB, a.DestinationID)
		_ = s.push(ctx, a, dom, dest, pushUpdate, true)
	}
	return s.view(a), nil
}

// Sync implements httpapi.Alias and the cf_sync_alias job: re-push to the
// backend now. A backend failure is recorded on the row and returned (the
// view is returned with it), so the API reports it and the job runner
// retries on its schedule. Sync never queues another job itself.
func (s *Service) Sync(ctx context.Context, id string) (*model.AliasView, error) {
	a, err := s.get(ctx, id)
	if err != nil {
		return nil, err
	}
	dom, err := s.domain(ctx, s.d.Store.DB, a.DomainID)
	if err != nil {
		return nil, model.NotFound("domain")
	}
	dest, _ := s.destination(ctx, s.d.Store.DB, a.DestinationID)
	kind := pushUpdate
	if a.Status == model.AliasDeleted {
		kind = pushDelete
	}
	if err := s.push(ctx, a, dom, dest, kind, false); err != nil {
		return s.view(a), fmt.Errorf("alias: backend sync of %s: %w", a.Address, err)
	}
	return s.view(a), nil
}

// Preview implements httpapi.Alias (POST /v1/generate/alias): a local part
// for the domain and format without storing anything.
func (s *Service) Preview(ctx context.Context, domainID, format, site string) (string, string, error) {
	if format == "" {
		format = s.setting(ctx, model.SettingDefaultAliasFormat, model.AliasFormatWords)
	}
	if format == model.AliasFormatCustom || !ValidFormat(format) {
		return "", "", model.Invalid(map[string]string{"format": "must be words, site, chars or uuid"})
	}
	var dom *model.Domain
	var err error
	if domainID != "" {
		dom, err = s.domain(ctx, s.d.Store.DB, domainID)
		if err != nil {
			return "", "", model.Invalid(map[string]string{"domain_id": "unknown domain"})
		}
	} else {
		dom, err = DefaultDomain(ctx, s.d.Store.DB, s.setting(ctx, model.SettingDefaultDomainID, ""))
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", model.Invalid(map[string]string{"domain_id": "no default domain is configured"})
		} else if err != nil {
			return "", "", err
		}
	}
	local, err := s.pickLocalPart(ctx, dom, format, "", site)
	if err != nil {
		return "", "", err
	}
	return local, local + "@" + dom.Name, nil
}

// contactView renders a contact; name is empty while locked.
func (s *Service) contactView(ctx context.Context, c *model.Contact, dom *model.Domain) model.ContactView {
	v := model.ContactView{
		ID: c.ID, Address: c.Address, Status: c.Status, NIn: c.NIn, NOut: c.NOut,
		FirstSeenAt: c.FirstSeenAt, LastInboundAt: c.LastInboundAt, LastOutboundAt: c.LastOutboundAt,
	}
	if len(c.NameEnc) > 0 {
		if pt, err := s.d.Crypto.Dec("contact", c.ID, "name_enc", c.NameEnc); err == nil {
			v.Name = string(pt)
		}
	}
	if dom != nil {
		if s.setting(ctx, model.SettingReverseAliasIncludeSender, "0") == "1" {
			v.ReverseAlias = ReverseAliasWithSender(c.ReverseToken, c.Address, dom.ReplyDomain)
		} else {
			v.ReverseAlias = ReverseAlias(c.ReverseToken, dom.ReplyDomain)
		}
	}
	return v
}

// Contacts implements httpapi.Alias.
func (s *Service) Contacts(ctx context.Context, aliasID, status string) ([]model.ContactView, error) {
	a, err := s.get(ctx, aliasID)
	if err != nil {
		return nil, err
	}
	if status != "" && !ValidContactStatus(ContactStatus(status)) {
		return nil, model.Invalid(map[string]string{"status": "unknown status"})
	}
	dom, _ := s.domain(ctx, s.d.Store.DB, a.DomainID)
	rows, err := store.ListContacts(ctx, s.d.Store.DB, a.ID, status)
	if err != nil {
		return nil, err
	}
	out := make([]model.ContactView, 0, len(rows))
	for i := range rows {
		out = append(out, s.contactView(ctx, &rows[i], dom))
	}
	return out, nil
}

// CreateContact implements httpapi.Alias: an approved contact created by
// the user so the reverse alias can be used from any mail client.
func (s *Service) CreateContact(ctx context.Context, aliasID, address, name string) (*model.ContactView, error) {
	a, err := s.get(ctx, aliasID)
	if err != nil {
		return nil, err
	}
	norm, ok := NormalizeAddress(address)
	if !ok {
		return nil, model.Invalid(map[string]string{"address": "invalid email address"})
	}
	dom, _ := s.domain(ctx, s.d.Store.DB, a.DomainID)
	var c *model.Contact
	err = s.d.Store.Tx(ctx, func(tx *sql.Tx) error {
		existing, err := store.GetContactByAddress(ctx, tx, a.ID, norm)
		if err == nil {
			c = existing
			if c.Status == model.ContactPending {
				c.Status = model.ContactApproved
			}
			if n := strings.TrimSpace(name); n != "" {
				enc, err := s.d.Crypto.Enc("contact", c.ID, "name_enc", []byte(n))
				if err != nil {
					return err
				}
				c.NameEnc = enc
			}
			return store.UpdateContact(ctx, tx, c)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		tok, err := NewReverseToken()
		if err != nil {
			return err
		}
		c = &model.Contact{ID: ids.New(), AliasID: a.ID, Address: norm, ReverseToken: tok, Status: model.ContactApproved, FirstSeenAt: s.now()}
		if n := strings.TrimSpace(name); n != "" {
			enc, err := s.d.Crypto.Enc("contact", c.ID, "name_enc", []byte(n))
			if err != nil {
				return err
			}
			c.NameEnc = enc
		}
		return store.InsertContact(ctx, tx, c)
	})
	if err != nil {
		return nil, err
	}
	v := s.contactView(ctx, c, dom)
	return &v, nil
}

// UpdateContact implements httpapi.Alias (PATCH /v1/contacts/{id}).
// Approving releases held messages, blocking discards them.
func (s *Service) UpdateContact(ctx context.Context, contactID string, patch model.ContactPatch) (*model.ContactView, error) {
	c, err := store.GetContact(ctx, s.d.Store.DB, contactID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, model.NotFound("contact")
		}
		return nil, err
	}
	if patch.Status != nil && !ValidContactStatus(ContactStatus(*patch.Status)) {
		return nil, model.Invalid(map[string]string{"status": "must be pending, approved or blocked"})
	}
	if patch.Name != nil {
		n := strings.TrimSpace(*patch.Name)
		if n == "" {
			c.NameEnc = nil
		} else {
			enc, err := s.d.Crypto.Enc("contact", c.ID, "name_enc", []byte(n))
			if err != nil {
				return nil, err
			}
			c.NameEnc = enc
		}
	}
	prev := c.Status
	if patch.Status != nil {
		c.Status = *patch.Status
	}
	if err := store.UpdateContact(ctx, s.d.Store.DB, c); err != nil {
		return nil, err
	}
	if patch.Status != nil && prev != c.Status {
		s.afterStatus(ctx, c)
	}
	a, err := s.get(ctx, c.AliasID)
	var dom *model.Domain
	if err == nil {
		dom, _ = s.domain(ctx, s.d.Store.DB, a.DomainID)
	}
	v := s.contactView(ctx, c, dom)
	return &v, nil
}

// afterStatus runs the held message side effects of a status change.
func (s *Service) afterStatus(ctx context.Context, c *model.Contact) {
	if s.d.Held == nil {
		return
	}
	var err error
	switch c.Status {
	case model.ContactApproved:
		err = s.d.Held.ReleaseHeld(ctx, c.ID)
		s.audit(ctx, "contact_approve", c.Address)
	case model.ContactBlocked:
		err = s.d.Held.DiscardHeld(ctx, c.ID)
		s.audit(ctx, "contact_block", c.Address)
	}
	if errors.Is(err, vault.ErrLocked) {
		// The contact is approved; the bodies cannot be read while locked.
		// ReleaseApproved forwards them after the next unlock.
		s.d.Logger.Info("alias: held messages wait for unlock", "contact", c.ID)
		return
	}
	if err != nil {
		s.d.Logger.Warn("alias: held messages", "contact", c.ID, "err", err)
	}
}

// DeleteContact implements httpapi.Alias.
func (s *Service) DeleteContact(ctx context.Context, contactID string) error {
	err := store.DeleteContact(ctx, s.d.Store.DB, contactID)
	if errors.Is(err, sql.ErrNoRows) {
		return model.NotFound("contact")
	}
	return err
}

// Requests implements httpapi.Alias (GET /v1/requests).
func (s *Service) Requests(ctx context.Context) ([]model.RequestView, error) {
	// Messages approved while the vault was locked are still held; the UI
	// polls this route, so forward them here once the vault is open.
	if s.d.Held != nil && !s.d.Crypto.Locked() {
		if n, err := s.d.Held.ReleaseApproved(ctx); err != nil {
			s.d.Logger.Warn("alias: release approved held messages", "err", err)
		} else if n > 0 {
			s.d.Logger.Info("alias: released held messages of approved contacts", "count", n)
		}
	}
	rows, err := store.ListPendingRequests(ctx, s.d.Store.DB)
	if err != nil {
		return nil, err
	}
	out := make([]model.RequestView, 0, len(rows))
	doms := map[string]*model.Domain{}
	aliases := map[string]*model.Alias{}
	labels := map[string]string{}
	for i := range rows {
		pr := &rows[i]
		a, ok := aliases[pr.Contact.AliasID]
		if !ok {
			if a, err = store.GetAlias(ctx, s.d.Store.DB, pr.Contact.AliasID); err == nil {
				aliases[a.ID] = a
			} else {
				a = nil
			}
		}
		var dom *model.Domain
		if a != nil {
			if d, ok := doms[a.DomainID]; ok {
				dom = d
			} else if d, err := s.domain(ctx, s.d.Store.DB, a.DomainID); err == nil {
				doms[a.DomainID] = d
				dom = d
			}
		}
		rv := model.RequestView{Contact: s.contactView(ctx, &pr.Contact, dom), HeldCount: pr.HeldCount, LatestAt: pr.LatestAt}
		if a != nil {
			rv.AliasID, rv.AliasAddress = a.ID, a.Address
			rv.IdentityLabel = s.identityLabel(ctx, labels, a.IdentityID)
		}
		if pr.LatestMessage != "" {
			if m, err := store.GetMessage(ctx, s.d.Store.DB, pr.LatestMessage); err == nil && len(m.SubjectEnc) > 0 {
				if pt, err := s.d.Crypto.Dec("message", m.ID, "subject_enc", m.SubjectEnc); err == nil {
					rv.LatestSubject = string(pt)
				}
			}
		}
		out = append(out, rv)
	}
	return out, nil
}

// identityLabel decrypts the label of an identity once per call (cache
// keyed by id); it is empty while the vault is locked or when the row is
// gone.
func (s *Service) identityLabel(ctx context.Context, cache map[string]string, identityID string) string {
	if l, ok := cache[identityID]; ok {
		return l
	}
	l := ""
	if it, err := store.GetIdentity(ctx, s.d.Store.DB, identityID); err == nil && len(it.LabelEnc) > 0 {
		if pt, err := s.d.Crypto.Dec("identity", identityID, "label_enc", it.LabelEnc); err == nil {
			l = string(pt)
		}
	}
	cache[identityID] = l
	return l
}

// Approve implements httpapi.Alias (POST /v1/requests/{id}/approve).
func (s *Service) Approve(ctx context.Context, contactID string) error {
	st := model.ContactApproved
	_, err := s.UpdateContact(ctx, contactID, model.ContactPatch{Status: &st})
	return err
}

// Block implements httpapi.Alias (POST /v1/requests/{id}/block).
func (s *Service) Block(ctx context.Context, contactID string) error {
	st := model.ContactBlocked
	_, err := s.UpdateContact(ctx, contactID, model.ContactPatch{Status: &st})
	return err
}

// Purge runs the purge of one deleted alias whose purge_after has passed:
// burn the address, delete the row, tell the backend. The jobs step calls
// it from the purge job.
func (s *Service) Purge(ctx context.Context, a *model.Alias) error {
	if !Purgeable(Status(a.Status)) {
		return fmt.Errorf("%w: only deleted aliases are purged", ErrTransition)
	}
	if s.d.Backends != nil {
		if dom, err := s.domain(ctx, s.d.Store.DB, a.DomainID); err == nil && dom.Backend != model.BackendNativeSMTP {
			if b, err := s.d.Backends.Get(dom.Backend); err == nil {
				if err := b.DeleteAlias(ctx, a, true); err != nil {
					s.d.Logger.Warn("alias: backend purge", "alias", a.Address, "err", err)
				}
			}
		}
	}
	if err := s.d.Store.Tx(ctx, func(tx *sql.Tx) error {
		return store.PurgeAlias(ctx, tx, a, s.now())
	}); err != nil {
		return err
	}
	s.audit(ctx, "alias_purge", a.Address)
	return nil
}
