package httpapi

import (
	"net/http"
	"strings"

	"github.com/SwathiMystery/veil/internal/mail"
	"github.com/SwathiMystery/veil/internal/model"
)

// Contact and request routes of docs/SPEC.md section 6 ("Aliases, contacts,
// requests", second half). All are session only (S): the extension and the
// CLI have no business approving senders.

type contactHandlers struct{ d Deps }

func init() {
	Register(AreaFunc(func(mux *http.ServeMux, d Deps) {
		h := contactHandlers{d}
		Handle(mux, d, "GET /v1/aliases/{id}/contacts", S|C, h.list)
		Handle(mux, d, "POST /v1/aliases/{id}/contacts", S|C, h.create)
		Handle(mux, d, "PATCH /v1/contacts/{id}", S|C, h.update)
		Handle(mux, d, "DELETE /v1/contacts/{id}", S|C, h.delete)
		Handle(mux, d, "GET /v1/requests", S|C, h.requests)
		Handle(mux, d, "POST /v1/requests/{contact_id}/approve", S|C, h.approve)
		Handle(mux, d, "POST /v1/requests/{contact_id}/block", S|C, h.block)
	}))
}

func (h contactHandlers) svc(w http.ResponseWriter) (Alias, bool) {
	if h.d.Alias == nil {
		WriteError(w, notConfigured)
		return nil, false
	}
	return h.d.Alias, true
}

// list: GET /v1/aliases/{id}/contacts?status= returns a bare array.
func (h contactHandlers) list(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	status := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status")))
	switch status {
	case "", model.ContactPending, model.ContactApproved, model.ContactBlocked:
	default:
		WriteError(w, model.Invalid(map[string]string{"status": "must be pending, approved or blocked"}))
		return
	}
	items, err := svc.Contacts(r.Context(), id, status)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteArray(w, items)
}

// contactCreated is the 201 body of POST /v1/aliases/{id}/contacts.
type contactCreated struct {
	ID           string `json:"id"`
	ReverseAlias string `json:"reverse_alias"`
}

// create: POST /v1/aliases/{id}/contacts {"address","name"?} creates the
// contact so the user can initiate a conversation from any mail client by
// writing to its reverse alias.
func (h contactHandlers) create(w http.ResponseWriter, r *http.Request) {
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
		Address string `json:"address"`
		Name    string `json:"name"`
	}
	if err := ReadJSON(w, r, &req); err != nil {
		WriteError(w, err)
		return
	}
	address := mail.NormalizeAddress(strings.TrimSpace(req.Address))
	name := mail.StripCRLF(strings.TrimSpace(req.Name))
	fields := map[string]string{}
	if address == "" {
		fields["address"] = "a valid email address is required"
	}
	if len(name) > mail.MaxDisplayName*4 {
		fields["name"] = "too long"
	}
	if len(fields) > 0 {
		WriteError(w, model.Invalid(fields))
		return
	}
	c, err := svc.CreateContact(r.Context(), id, address, name)
	if err != nil {
		WriteError(w, err)
		return
	}
	auditLog(r.Context(), h.d, eventContactCreated, "contact "+c.ID+" on alias "+id+" for "+mail.HashedAddress(address))
	WriteJSON(w, http.StatusCreated, contactCreated{ID: c.ID, ReverseAlias: c.ReverseAlias})
}

// update: PATCH /v1/contacts/{id} {"status","name"?}. Approving releases
// held messages into the outbox (the service does that).
func (h contactHandlers) update(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	var patch model.ContactPatch
	if err := ReadJSON(w, r, &patch); err != nil {
		WriteError(w, err)
		return
	}
	if patch.Status == nil && patch.Name == nil {
		WriteError(w, model.BadRequest("Nothing to update."))
		return
	}
	if patch.Status != nil {
		s := strings.ToLower(strings.TrimSpace(*patch.Status))
		patch.Status = &s
		if s != model.ContactApproved && s != model.ContactBlocked && s != model.ContactPending {
			WriteError(w, model.Invalid(map[string]string{"status": "must be approved, blocked or pending"}))
			return
		}
	}
	if patch.Name != nil {
		n := mail.StripCRLF(strings.TrimSpace(*patch.Name))
		patch.Name = &n
	}
	c, err := svc.UpdateContact(r.Context(), id, patch)
	if err != nil {
		WriteError(w, err)
		return
	}
	detail := "contact " + id
	if patch.Status != nil {
		detail += " status " + *patch.Status
	}
	auditLog(r.Context(), h.d, eventContactUpdated, detail)
	WriteJSON(w, http.StatusOK, c)
}

// delete: DELETE /v1/contacts/{id}.
func (h contactHandlers) delete(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	if err := svc.DeleteContact(r.Context(), id); err != nil {
		WriteError(w, err)
		return
	}
	auditLog(r.Context(), h.d, eventContactDeleted, "contact "+id)
	NoContent(w)
}

// requests: GET /v1/requests lists pending senders with held mail.
func (h contactHandlers) requests(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	items, err := svc.Requests(r.Context())
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteArray(w, items)
}

// approve: POST /v1/requests/{contact_id}/approve releases the held mail.
func (h contactHandlers) approve(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "contact_id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	if err := svc.Approve(r.Context(), id); err != nil {
		WriteError(w, err)
		return
	}
	auditLog(r.Context(), h.d, eventRequestApproved, "contact "+id)
	NoContent(w)
}

// block: POST /v1/requests/{contact_id}/block discards the held mail.
func (h contactHandlers) block(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "contact_id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	if err := svc.Block(r.Context(), id); err != nil {
		WriteError(w, err)
		return
	}
	auditLog(r.Context(), h.d, eventRequestBlocked, "contact "+id)
	NoContent(w)
}
