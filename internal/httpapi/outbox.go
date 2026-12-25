package httpapi

import (
	"net/http"
	"strings"

	"github.com/SwathiMystery/veil/internal/model"
)

// Outbox routes of docs/SPEC.md section 6 ("Messages and sending", last
// three rows). They work while the vault is locked: queued bytes are S
// class and the view carries no decrypted content.

type outboxHandlers struct{ d Deps }

func init() {
	Register(AreaFunc(func(mux *http.ServeMux, d Deps) {
		h := outboxHandlers{d}
		Handle(mux, d, "GET /v1/outbox", S|C, h.list)
		Handle(mux, d, "POST /v1/outbox/{id}/retry", S|C, h.retry)
		Handle(mux, d, "DELETE /v1/outbox/{id}", S|C, h.delete)
	}))
}

func (h outboxHandlers) svc(w http.ResponseWriter) (Mail, bool) {
	if h.d.Mail == nil {
		WriteError(w, notConfigured)
		return nil, false
	}
	return h.d.Mail, true
}

// list: GET /v1/outbox?status= returns a bare array, newest first.
func (h outboxHandlers) list(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	status := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status")))
	switch status {
	case "", model.OutboxQueued, model.OutboxSending, model.OutboxSent, model.OutboxFailed, model.OutboxBounced:
	default:
		WriteError(w, model.Invalid(map[string]string{"status": "must be queued, sending, sent, failed or bounced"}))
		return
	}
	items, err := svc.Outbox(r.Context(), status)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteArray(w, items)
}

// retry: POST /v1/outbox/{id}/retry puts a failed row back on the queue.
func (h outboxHandlers) retry(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	if err := svc.RetryOutbox(r.Context(), id); err != nil {
		WriteError(w, err)
		return
	}
	auditLog(r.Context(), h.d, eventOutboxRetried, "outbox "+id)
	NoContent(w)
}

// delete: DELETE /v1/outbox/{id}.
func (h outboxHandlers) delete(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	if err := svc.DeleteOutbox(r.Context(), id); err != nil {
		WriteError(w, err)
		return
	}
	auditLog(r.Context(), h.d, eventOutboxDeleted, "outbox "+id)
	NoContent(w)
}
