package httpapi

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/SwathiMystery/veil/internal/backend/cloudflare"
	"github.com/SwathiMystery/veil/internal/backend/native"
	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/mail"
	"github.com/SwathiMystery/veil/internal/mail/egress"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/ratelimit"
	"github.com/SwathiMystery/veil/internal/store"
)

// Destination routes of docs/SPEC.md section 6 ("Domains, Cloudflare,
// destinations", destination half) and the destination half of
// BackendService (domains.go). Verification codes travel through the
// outbox as kind "verify"; Cloudflare addresses are registered next to
// them when a token is configured.

type destinationHandlers struct{ d Deps }

func init() {
	Register(AreaFunc(func(mux *http.ServeMux, d Deps) {
		h := destinationHandlers{d}
		Handle(mux, d, "GET /v1/destinations", S|C, h.list)
		Handle(mux, d, "POST /v1/destinations", S|C, h.create)
		Handle(mux, d, "POST /v1/destinations/{id}/verify", S|C, h.verify)
		Handle(mux, d, "POST /v1/destinations/{id}/resend", S|C, h.resend)
		Handle(mux, d, "PATCH /v1/destinations/{id}", S|C, h.update)
		Handle(mux, d, "DELETE /v1/destinations/{id}", S|C, h.delete)
	}))
}

func (h destinationHandlers) svc(w http.ResponseWriter) (Backends, bool) {
	if h.d.Backends == nil {
		WriteError(w, notConfigured)
		return nil, false
	}
	return h.d.Backends, true
}

// list: GET /v1/destinations returns a bare array.
func (h destinationHandlers) list(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	items, err := svc.Destinations(r.Context())
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteArray(w, items)
}

// create: POST /v1/destinations {"kind","address"}.
func (h destinationHandlers) create(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	var req struct {
		Kind    string `json:"kind"`
		Address string `json:"address"`
	}
	if err := ReadJSON(w, r, &req); err != nil {
		WriteError(w, err)
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind == "" {
		kind = model.DestinationEmail
	}
	fields := map[string]string{}
	if kind != model.DestinationEmail && kind != model.DestinationPhone {
		fields["kind"] = "must be email or phone"
	}
	if strings.TrimSpace(req.Address) == "" {
		fields["address"] = "required"
	}
	if len(fields) > 0 {
		WriteError(w, model.Invalid(fields))
		return
	}
	dest, err := svc.CreateDestination(r.Context(), kind, strings.TrimSpace(req.Address))
	if err != nil {
		WriteError(w, err)
		return
	}
	auditLog(r.Context(), h.d, eventDestinationCreated, "destination "+dest.ID+" "+mail.HashedAddress(dest.Address))
	WriteJSON(w, http.StatusCreated, dest)
}

// verify: POST /v1/destinations/{id}/verify {"code"}.
func (h destinationHandlers) verify(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := ReadJSON(w, r, &req); err != nil {
		WriteError(w, err)
		return
	}
	code := strings.TrimSpace(req.Code)
	if len(code) != native.CodeDigits || strings.Trim(code, "0123456789") != "" {
		WriteError(w, model.Invalid(map[string]string{"code": "6 digits"}))
		return
	}
	dest, err := svc.VerifyDestination(r.Context(), id, code)
	if err != nil {
		WriteError(w, err)
		return
	}
	auditLog(r.Context(), h.d, eventDestinationVerified, "destination "+id)
	WriteJSON(w, http.StatusOK, dest)
}

// resend: POST /v1/destinations/{id}/resend.
func (h destinationHandlers) resend(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	if err := svc.ResendDestination(r.Context(), id); err != nil {
		WriteError(w, err)
		return
	}
	NoContent(w)
}

// destinationHealer is the optional "Mark healthy" action of section 7.8
// (PATCH {"healthy":true}); BackendService implements it.
type destinationHealer interface {
	MarkDestinationHealthy(ctx context.Context, id string) error
}

// update: PATCH /v1/destinations/{id} {"is_default":true} or
// {"healthy":true}.
func (h destinationHandlers) update(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	var req struct {
		IsDefault *bool `json:"is_default"`
		Healthy   *bool `json:"healthy"`
	}
	if err := ReadJSON(w, r, &req); err != nil {
		WriteError(w, err)
		return
	}
	if (req.IsDefault == nil || !*req.IsDefault) && (req.Healthy == nil || !*req.Healthy) {
		WriteError(w, model.Invalid(map[string]string{"is_default": "set is_default or healthy to true"}))
		return
	}
	var dest *model.DestinationView
	if req.Healthy != nil && *req.Healthy {
		healer, ok := svc.(destinationHealer)
		if !ok {
			WriteError(w, model.ErrNotImplemented)
			return
		}
		if err := healer.MarkDestinationHealthy(r.Context(), id); err != nil {
			WriteError(w, err)
			return
		}
		auditLog(r.Context(), h.d, eventDestinationHealthy, "destination "+id)
		list, err := svc.Destinations(r.Context())
		if err != nil {
			WriteError(w, err)
			return
		}
		for i := range list {
			if list[i].ID == id {
				dest = &list[i]
			}
		}
		if dest == nil {
			WriteError(w, model.NotFound("destination"))
			return
		}
	}
	if req.IsDefault != nil && *req.IsDefault {
		d, err := svc.SetDefaultDestination(r.Context(), id)
		if err != nil {
			WriteError(w, err)
			return
		}
		dest = d
	}
	WriteJSON(w, http.StatusOK, dest)
}

// delete: DELETE /v1/destinations/{id}; 409 in_use while aliases forward
// to it.
func (h destinationHandlers) delete(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	if err := svc.DeleteDestination(r.Context(), id); err != nil {
		WriteError(w, err)
		return
	}
	auditLog(r.Context(), h.d, eventDestinationDeleted, "destination "+id)
	NoContent(w)
}

// Errors of the destination service.
var (
	errDestinationExists = model.Conflict("destination_exists", "This address is already a destination.")
	errDestinationInUse  = model.Conflict("in_use", "Aliases still forward to this destination.")
	errDestUnverified    = model.Conflict("destination_unverified", "Verify this destination before making it the default.")
	errNoDomainForCode   = model.Conflict("no_domain", "Add a domain before verification codes can be mailed.")
)

func destinationView(d *model.Destination) model.DestinationView {
	return model.DestinationView{
		ID:           d.ID,
		Kind:         d.Kind,
		Address:      d.Address,
		VerifiedAt:   d.VerifiedAt,
		CFVerifiedAt: d.CFVerifiedAt,
		CFAddressID:  d.CFAddressID,
		IsDefault:    d.IsDefault,
		HardBounces:  int(d.HardBounces),
		UnhealthyAt:  d.UnhealthyAt,
	}
}

func (s *BackendService) loadDestination(ctx context.Context, id string) (*model.Destination, error) {
	d, err := store.GetDestination(ctx, s.o.Store.DB, id)
	if err != nil {
		if store.IsNoRows(err) {
			return nil, model.NotFound("destination")
		}
		return nil, err
	}
	return d, nil
}

// Destinations implements Backends.
func (s *BackendService) Destinations(ctx context.Context) ([]model.DestinationView, error) {
	rows, err := store.ListDestinations(ctx, s.o.Store.DB)
	if err != nil {
		return nil, err
	}
	out := make([]model.DestinationView, 0, len(rows))
	for i := range rows {
		out = append(out, destinationView(&rows[i]))
	}
	return out, nil
}

// CreateDestination implements Backends. Phone destinations are R2 (501).
// The first destination becomes the default. A code is mailed when an
// outbox and a domain exist; the Cloudflare address is created when a
// token is configured. Neither failure blocks the 201: resend repeats
// both.
func (s *BackendService) CreateDestination(ctx context.Context, kind, address string) (*model.DestinationView, error) {
	switch kind {
	case model.DestinationEmail:
	case model.DestinationPhone:
		return nil, model.ErrNotImplemented
	default:
		return nil, model.Invalid(map[string]string{"kind": "must be email or phone"})
	}
	addr := mail.NormalizeAddress(address)
	if addr == "" {
		return nil, model.Invalid(map[string]string{"address": "a valid email address is required"})
	}
	if _, err := store.GetDestinationByAddress(ctx, s.o.Store.DB, addr); err == nil {
		return nil, errDestinationExists
	} else if !store.IsNoRows(err) {
		return nil, err
	}
	existing, err := store.ListDestinations(ctx, s.o.Store.DB)
	if err != nil {
		return nil, err
	}
	dest := &model.Destination{
		ID:        ids.New(),
		Kind:      kind,
		Address:   addr,
		IsDefault: len(existing) == 0,
		CreatedAt: s.o.Now().Unix(),
	}
	err = s.o.Store.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.InsertDestination(ctx, tx, dest); err != nil {
			return err
		}
		if dest.IsDefault {
			// The first destination is the default: keep the setting the
			// alias service reads in step with the row flag, unless the
			// user already chose one.
			if _, ok, err := store.GetSetting(ctx, tx, model.SettingDefaultDestinationID); err != nil {
				return err
			} else if !ok {
				return store.SetSetting(ctx, tx, model.SettingDefaultDestinationID, dest.ID)
			}
		}
		return nil
	})
	if err != nil {
		if store.IsUnique(err) {
			return nil, errDestinationExists
		}
		return nil, err
	}
	if err := s.sendCode(ctx, dest); err != nil {
		s.o.Logger.Warn("verification code not sent", "destination", dest.ID, "err", err)
	}
	s.registerCF(ctx, dest)
	fresh, err := s.loadDestination(ctx, dest.ID)
	if err != nil {
		return nil, err
	}
	v := destinationView(fresh)
	return &v, nil
}

// registerCF creates the Cloudflare address for dest when a Cloudflare
// service and a token exist. Failures are logged; the UI shows the
// unverified state and resend retries.
func (s *BackendService) registerCF(ctx context.Context, dest *model.Destination) {
	cf := s.cf()
	if cf == nil {
		return
	}
	if err := cf.RegisterDestination(ctx, dest); err != nil {
		if errors.Is(err, cloudflare.ErrTokenMissing) || errors.Is(err, cloudflare.ErrAccountMissing) {
			s.o.Logger.Debug("cloudflare destination not registered", "destination", dest.ID, "err", err)
			return
		}
		s.o.Logger.Warn("cloudflare destination registration failed", "destination", dest.ID, "err", err)
	}
}

// sendCode issues a fresh 6 digit code and queues the verification mail,
// honoring the 3 sends per hour per address limit. Without an outbox
// nothing is issued (there is no way to deliver the code). Without a
// domain the error names the fix.
func (s *BackendService) sendCode(ctx context.Context, dest *model.Destination) error {
	if s.o.Outbox == nil {
		s.o.Logger.Debug("no outbox wired; verification code not sent", "destination", dest.ID)
		return nil
	}
	domain, err := store.FirstDomainName(ctx, s.o.Store.DB)
	if err != nil {
		return err
	}
	if domain == "" {
		return errNoDomainForCode
	}
	if ok, wait := s.o.Limits.DestCodeSend.Allow(dest.Address); !ok {
		return ratelimit.Err(wait)
	}
	var code string
	err = s.o.Store.Tx(ctx, func(tx *sql.Tx) error {
		c, _, err := s.o.Verifier.Issue(ctx, tx, dest.ID)
		code = c
		return err
	})
	if err != nil {
		return err
	}
	now := s.o.Now()
	from := egress.DefaultTestFrom + "@" + domain
	raw := native.VerifyMessage(from, dest.Address, code, now, ids.New()+"@"+domain)
	_, err = s.o.Outbox.Enqueue(ctx, egress.Item{
		Kind:          model.OutboxVerify,
		DestinationID: dest.ID,
		Envelope:      egress.Envelope{From: from, To: []string{dest.Address}},
		Raw:           raw,
		Sign:          true,
	})
	if err != nil {
		return fmt.Errorf("queue verification mail: %w", err)
	}
	return nil
}

// VerifyDestination implements Backends: the code flow of native.Verifier
// (5 attempts, 15 minute TTL). Error codes: 422 code_invalid, 409
// code_expired, code_burned, code_missing, already_verified.
func (s *BackendService) VerifyDestination(ctx context.Context, id, code string) (*model.DestinationView, error) {
	dest, err := s.loadDestination(ctx, id)
	if err != nil {
		return nil, err
	}
	// Check runs on the plain handle, not in Tx: a wrong code must keep its
	// attempt increment, which a rolled back transaction would lose.
	if err := s.o.Verifier.Check(ctx, s.o.Store.DB, dest, code); err != nil {
		return nil, err
	}
	fresh, err := s.loadDestination(ctx, id)
	if err != nil {
		return nil, err
	}
	v := destinationView(fresh)
	return &v, nil
}

// ResendDestination implements Backends: a new code (rate limited to 3 per
// hour per address) and, for Cloudflare, a fresh address registration when
// the previous one expired or never happened.
func (s *BackendService) ResendDestination(ctx context.Context, id string) error {
	dest, err := s.loadDestination(ctx, id)
	if err != nil {
		return err
	}
	cfPending := s.cf() != nil && dest.CFVerifiedAt == 0
	if dest.VerifiedAt != 0 && !cfPending {
		return native.ErrAlreadyVerified
	}
	if dest.VerifiedAt == 0 {
		if err := s.sendCode(ctx, dest); err != nil {
			return err
		}
	}
	if cfPending {
		s.registerCF(ctx, dest)
	}
	return nil
}

// SetDefaultDestination implements Backends; the destination must be
// verified so new aliases can forward to it.
func (s *BackendService) SetDefaultDestination(ctx context.Context, id string) (*model.DestinationView, error) {
	dest, err := s.loadDestination(ctx, id)
	if err != nil {
		return nil, err
	}
	if dest.VerifiedAt == 0 {
		return nil, errDestUnverified
	}
	err = s.o.Store.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.SetDefaultDestination(ctx, tx, dest.ID); err != nil {
			return err
		}
		// The setting and destination.is_default never diverge: the alias
		// service derives the default from the setting when it is set.
		return store.SetSetting(ctx, tx, model.SettingDefaultDestinationID, dest.ID)
	})
	if err != nil {
		return nil, err
	}
	dest.IsDefault = true
	v := destinationView(dest)
	return &v, nil
}

// DeleteDestination implements Backends: 409 in_use while any alias row
// forwards to it; the Cloudflare address is removed best effort. When the
// row was the default_destination_id setting, the setting moves to the
// remaining is_default destination or is cleared, in the same transaction,
// so alias creation and catch-all auto creation never load a dead id.
func (s *BackendService) DeleteDestination(ctx context.Context, id string) error {
	dest, err := s.loadDestination(ctx, id)
	if err != nil {
		return err
	}
	n, err := store.CountDestinationAliases(ctx, s.o.Store.DB, dest.ID)
	if err != nil {
		return err
	}
	if n > 0 {
		return errDestinationInUse
	}
	err = s.o.Store.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.DeleteDestination(ctx, tx, dest.ID); err != nil {
			if store.IsConstraint(err) {
				return errDestinationInUse
			}
			return err
		}
		return clearDefaultDestination(ctx, tx, dest.ID)
	})
	if err != nil {
		return err
	}
	if cf := s.cf(); cf != nil && dest.CFAddressID != "" {
		if err := cf.RemoveDestination(ctx, dest); err != nil {
			s.o.Logger.Warn("cloudflare address not removed", "destination", dest.ID, "err", err)
		}
	}
	return nil
}

// MarkDestinationHealthy implements destinationHealer: clears hard_bounces
// and unhealthy_at and, through the outbox hook, resumes paused forwards.
func (s *BackendService) MarkDestinationHealthy(ctx context.Context, id string) error {
	dest, err := s.loadDestination(ctx, id)
	if err != nil {
		return err
	}
	if s.o.Healthy != nil {
		return s.o.Healthy(ctx, dest.ID)
	}
	return store.MarkDestinationHealthy(ctx, s.o.Store.DB, dest.ID)
}

// clearDefaultDestination drops the default_destination_id setting when it
// names the deleted destination, then points it at the remaining verified
// is_default destination when there is one. Run it inside the delete Tx.
func clearDefaultDestination(ctx context.Context, tx *sql.Tx, deletedID string) error {
	cur, ok, err := store.GetSetting(ctx, tx, model.SettingDefaultDestinationID)
	if err != nil {
		return err
	}
	if !ok || cur != deletedID {
		return nil
	}
	if err := store.DeleteSetting(ctx, tx, model.SettingDefaultDestinationID); err != nil {
		return err
	}
	rest, err := store.ListDestinations(ctx, tx)
	if err != nil {
		return err
	}
	for i := range rest {
		if rest[i].IsDefault && rest[i].VerifiedAt != 0 {
			return store.SetSetting(ctx, tx, model.SettingDefaultDestinationID, rest[i].ID)
		}
	}
	return nil
}
