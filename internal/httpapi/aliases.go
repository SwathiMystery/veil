package httpapi

import (
	"context"
	"net/http"
	"strings"

	"github.com/SwathiMystery/veil/internal/model"
)

// Alias routes of docs/SPEC.md section 6 ("Aliases, contacts, requests",
// first half). Everything here delegates to Deps.Alias; the handlers only
// shape the HTTP side and write audit rows.

// Audit event names used by the handler files of this step (aliases,
// contacts, domains, destinations, messages, outbox). The spec names no
// constants for them, so they live here in snake_case like the auth ones.
const (
	eventAliasCreated        = "alias_created"
	eventAliasUpdated        = "alias_updated"
	eventAliasDeleted        = "alias_deleted"
	eventAliasRestored       = "alias_restored"
	eventAliasSynced         = "alias_synced"
	eventContactCreated      = "contact_created"
	eventContactUpdated      = "contact_updated"
	eventContactDeleted      = "contact_deleted"
	eventRequestApproved     = "request_approved"
	eventRequestBlocked      = "request_blocked"
	eventDomainCreated       = "domain_created"
	eventDomainUpdated       = "domain_updated"
	eventDomainDeleted       = "domain_deleted"
	eventDomainReconciled    = "domain_reconciled"
	eventWorkerSecretRotated = "worker_secret_rotated"
	eventDestinationCreated  = "destination_created"
	eventDestinationVerified = "destination_verified"
	eventDestinationDeleted  = "destination_deleted"
	eventDestinationHealthy  = "destination_marked_healthy"
	eventMessageDeleted      = "message_deleted"
	eventMessageReleased     = "message_released"
	eventMessageReplied      = "message_replied"
	eventMessageSent         = "message_sent"
	eventOutboxRetried       = "outbox_retried"
	eventOutboxDeleted       = "outbox_deleted"
)

// auditLog writes an audit row when an Audit sink is wired. The actor comes
// from the request principal ("system" on public routes).
func auditLog(ctx context.Context, d Deps, event, detail string) {
	if d.Audit == nil {
		return
	}
	d.Audit.Log(ctx, ActorFrom(ctx), event, detail)
}

// pathID returns the {name} path value, trimmed. Handlers answer 404 for an
// empty id so a request like "/v1/aliases/" never reaches a service with
// an empty key.
func pathID(r *http.Request, name string) string {
	return strings.TrimSpace(r.PathValue(name))
}

// notConfigured is the 503 for a route whose service was not wired.
var notConfigured = &model.Error{Status: http.StatusServiceUnavailable, Code: "busy",
	Message: "This feature is not configured on this server.", RetryAfter: 30}

type aliasHandlers struct{ d Deps }

func init() {
	Register(AreaFunc(func(mux *http.ServeMux, d Deps) {
		h := aliasHandlers{d}
		Handle(mux, d, "GET /v1/aliases", S|C, h.list)
		Handle(mux, d, "POST /v1/aliases", S|E|C|U, h.create)
		Handle(mux, d, "GET /v1/aliases/{id}", S|C, h.get)
		Handle(mux, d, "PATCH /v1/aliases/{id}", S|C, h.update)
		Handle(mux, d, "DELETE /v1/aliases/{id}", S|C, h.delete)
		Handle(mux, d, "POST /v1/aliases/{id}/restore", S|C, h.restore)
		Handle(mux, d, "POST /v1/aliases/{id}/sync", S|C, h.sync)
	}))
}

func (h aliasHandlers) svc(w http.ResponseWriter) (Alias, bool) {
	if h.d.Alias == nil {
		WriteError(w, notConfigured)
		return nil, false
	}
	return h.d.Alias, true
}

// list: GET /v1/aliases?identity_id=&status=&domain_id= returns the list
// envelope. The service returns every match at once, so next_cursor is
// always empty.
func (h aliasHandlers) list(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	q := r.URL.Query()
	status := strings.ToLower(strings.TrimSpace(q.Get("status")))
	switch status {
	case "", model.AliasActive, model.AliasDisabled, model.AliasDeleted:
	default:
		WriteError(w, model.Invalid(map[string]string{"status": "must be active, disabled or deleted"}))
		return
	}
	items, err := svc.List(r.Context(), model.AliasQuery{
		IdentityID: strings.TrimSpace(q.Get("identity_id")),
		Status:     status,
		DomainID:   strings.TrimSpace(q.Get("domain_id")),
	})
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteList(w, items, "")
}

// create: POST /v1/aliases.
func (h aliasHandlers) create(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	var req model.AliasCreate
	if err := ReadJSON(w, r, &req); err != nil {
		WriteError(w, err)
		return
	}
	req.IdentityID = strings.TrimSpace(req.IdentityID)
	req.DomainID = strings.TrimSpace(req.DomainID)
	req.DestinationID = strings.TrimSpace(req.DestinationID)
	req.Format = strings.ToLower(strings.TrimSpace(req.Format))
	req.Policy = strings.ToLower(strings.TrimSpace(req.Policy))
	req.LocalPart = strings.ToLower(strings.TrimSpace(req.LocalPart))
	fields := map[string]string{}
	if req.IdentityID == "" {
		fields["identity_id"] = "required"
	}
	switch req.Format {
	case "", model.AliasFormatWords, model.AliasFormatSite, model.AliasFormatChars, model.AliasFormatUUID, model.AliasFormatCustom:
	default:
		fields["format"] = "must be words, site, chars, uuid or custom"
	}
	switch req.Policy {
	case "", model.PolicyUnrestricted, model.PolicyApproval, model.PolicyLocked:
	default:
		fields["policy"] = "must be unrestricted, approval or locked"
	}
	if len(fields) > 0 {
		WriteError(w, model.Invalid(fields))
		return
	}
	a, err := svc.Create(r.Context(), req)
	if err != nil {
		WriteError(w, err)
		return
	}
	auditLog(r.Context(), h.d, eventAliasCreated, "alias "+a.ID+" for identity "+a.IdentityID)
	WriteJSON(w, http.StatusCreated, a)
}

// get: GET /v1/aliases/{id}.
func (h aliasHandlers) get(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	a, err := svc.Get(r.Context(), id)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, a)
}

// update: PATCH /v1/aliases/{id}. Status may only move between active and
// disabled here; deletion has its own route.
func (h aliasHandlers) update(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	var patch model.AliasPatch
	if err := ReadJSON(w, r, &patch); err != nil {
		WriteError(w, err)
		return
	}
	fields := map[string]string{}
	if patch.Status != nil {
		s := strings.ToLower(strings.TrimSpace(*patch.Status))
		patch.Status = &s
		if s != model.AliasActive && s != model.AliasDisabled {
			fields["status"] = "must be active or disabled"
		}
	}
	if patch.Policy != nil {
		p := strings.ToLower(strings.TrimSpace(*patch.Policy))
		patch.Policy = &p
		if p != model.PolicyUnrestricted && p != model.PolicyApproval && p != model.PolicyLocked {
			fields["policy"] = "must be unrestricted, approval or locked"
		}
	}
	if patch.FromName != nil {
		n := strings.TrimSpace(*patch.FromName)
		if strings.ContainsAny(n, "\r\n\x00") {
			fields["from_name"] = "must not contain line breaks"
		}
		if len(n) > 64 {
			fields["from_name"] = "at most 64 characters"
		}
		patch.FromName = &n
	}
	if patch.Status == nil && patch.Policy == nil && patch.Forward == nil && patch.KeepCopy == nil &&
		patch.AllowExtensions == nil && patch.DestinationID == nil && patch.FromName == nil {
		WriteError(w, model.BadRequest("Nothing to update."))
		return
	}
	if len(fields) > 0 {
		WriteError(w, model.Invalid(fields))
		return
	}
	a, err := svc.Update(r.Context(), id, patch)
	if err != nil {
		WriteError(w, err)
		return
	}
	auditLog(r.Context(), h.d, eventAliasUpdated, "alias "+id)
	WriteJSON(w, http.StatusOK, a)
}

// delete: DELETE /v1/aliases/{id} soft deletes (550 at RCPT from now on).
func (h aliasHandlers) delete(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	if err := svc.Delete(r.Context(), id); err != nil {
		WriteError(w, err)
		return
	}
	auditLog(r.Context(), h.d, eventAliasDeleted, "alias "+id)
	NoContent(w)
}

// restore: POST /v1/aliases/{id}/restore.
func (h aliasHandlers) restore(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	a, err := svc.Restore(r.Context(), id)
	if err != nil {
		WriteError(w, err)
		return
	}
	auditLog(r.Context(), h.d, eventAliasRestored, "alias "+id)
	WriteJSON(w, http.StatusOK, a)
}

// sync: POST /v1/aliases/{id}/sync re-pushes the alias to its backend.
func (h aliasHandlers) sync(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	a, err := svc.Sync(r.Context(), id)
	if err != nil {
		WriteError(w, err)
		return
	}
	auditLog(r.Context(), h.d, eventAliasSynced, "alias "+id)
	WriteJSON(w, http.StatusOK, a)
}
