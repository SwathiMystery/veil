package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/SwathiMystery/veil/internal/mail"
	"github.com/SwathiMystery/veil/internal/model"
)

// Message routes of docs/SPEC.md section 6 ("Messages and sending") except
// the outbox rows (outbox.go) and the public /view routes (view.go). The
// inbox needs the vault for subjects and bodies, so every route but release
// carries U; the CLI (veil inbox, veil send) calls all of them with a cli
// token, so each carries C. GET /v1/identities/{id}/messages and /otp-codes
// sit in the identities table and belong to identities.go.

// composeMaxBody bounds reply and send bodies: 25 MiB of attachments in
// base64 (4/3) plus room for the text parts and JSON framing.
const composeMaxBody = int64(mail.MaxMessageBytes)*4/3 + 2<<20

// viewTokenTTL is the lifetime of a /view token (section 7.10).
const viewTokenTTL = 10 * time.Minute

type messageHandlers struct{ d Deps }

func init() {
	Register(AreaFunc(func(mux *http.ServeMux, d Deps) {
		h := messageHandlers{d}
		Handle(mux, d, "GET /v1/messages", S|C|U, h.list)
		Handle(mux, d, "POST /v1/messages/send", S|C|U, h.send)
		Handle(mux, d, "GET /v1/messages/{id}", S|C|U, h.get)
		Handle(mux, d, "GET /v1/messages/{id}/view-token", S|U, h.viewToken)
		Handle(mux, d, "GET /v1/messages/{id}/raw", S|C|U, h.raw)
		Handle(mux, d, "PATCH /v1/messages/{id}", S|C|U, h.update)
		Handle(mux, d, "DELETE /v1/messages/{id}", S|C|U, h.delete)
		Handle(mux, d, "POST /v1/messages/{id}/release", S|C, h.release)
		Handle(mux, d, "POST /v1/messages/{id}/reply", S|C|U, h.reply)
	}))
}

func (h messageHandlers) svc(w http.ResponseWriter) (Mail, bool) {
	if h.d.Mail == nil {
		WriteError(w, notConfigured)
		return nil, false
	}
	return h.d.Mail, true
}

// list: GET /v1/messages with the section 6 filters. q is matched server
// side against the decrypted subject and the contact address by the
// service.
func (h messageHandlers) list(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	qv := r.URL.Query()
	channel := strings.ToLower(strings.TrimSpace(qv.Get("channel")))
	status := strings.ToLower(strings.TrimSpace(qv.Get("status")))
	fields := map[string]string{}
	switch channel {
	case "", model.ChannelEmail, model.ChannelSMS, model.ChannelMMS, model.ChannelCall, model.ChannelVoicemail, model.ChannelSystem:
	default:
		fields["channel"] = "unknown channel"
	}
	switch status {
	case "", model.MessageHeld, model.MessageStored, model.MessageForwarded, model.MessageDiscarded,
		model.MessageQueued, model.MessageSent, model.MessageFailed, model.MessageBounced:
	default:
		fields["status"] = "unknown status"
	}
	if len(fields) > 0 {
		WriteError(w, model.Invalid(fields))
		return
	}
	items, next, err := svc.Messages(r.Context(), model.MessageQuery{
		IdentityID: strings.TrimSpace(qv.Get("identity_id")),
		AliasID:    strings.TrimSpace(qv.Get("alias_id")),
		Channel:    channel,
		Status:     status,
		Unread:     QueryBool(r, "unread", false),
		Q:          strings.TrimSpace(qv.Get("q")),
		Limit:      Limit(r),
		Cursor:     Cursor(r),
	})
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteList(w, items, next)
}

// get: GET /v1/messages/{id}.
func (h messageHandlers) get(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	m, err := svc.Message(r.Context(), id)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, m)
}

// viewTokenBody is GET /v1/messages/{id}/view-token.
type viewTokenBody struct {
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expires_at"`
}

// viewToken: GET /v1/messages/{id}/view-token mints the 10 minute token the
// sandboxed iframe uses (section 7.10). The message must exist.
func (h messageHandlers) viewToken(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	if h.d.Vault == nil {
		WriteError(w, notConfigured)
		return
	}
	id := pathID(r, "id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	if _, err := svc.Message(r.Context(), id); err != nil {
		WriteError(w, err)
		return
	}
	exp := time.Now().Add(viewTokenTTL).Unix()
	WriteJSON(w, http.StatusOK, viewTokenBody{Token: MakeViewToken(h.d.Vault, id, exp), ExpiresAt: exp})
}

// raw: GET /v1/messages/{id}/raw downloads the stored bytes.
func (h messageHandlers) raw(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	raw, err := svc.Raw(r.Context(), id)
	if err != nil {
		WriteError(w, err)
		return
	}
	w.Header().Set("Content-Type", "message/rfc822")
	w.Header().Set("Content-Disposition", `attachment; filename="`+id+`.eml"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// update: PATCH /v1/messages/{id} {"read":bool}.
func (h messageHandlers) update(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	var body struct {
		Read *bool `json:"read"`
	}
	if err := ReadJSON(w, r, &body); err != nil {
		WriteError(w, err)
		return
	}
	if body.Read == nil {
		WriteError(w, model.Invalid(map[string]string{"read": "required"}))
		return
	}
	if err := svc.MarkRead(r.Context(), id, *body.Read); err != nil {
		WriteError(w, err)
		return
	}
	NoContent(w)
}

// delete: DELETE /v1/messages/{id}.
func (h messageHandlers) delete(w http.ResponseWriter, r *http.Request) {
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
	auditLog(r.Context(), h.d, eventMessageDeleted, "message "+id)
	NoContent(w)
}

// readOptionalJSON decodes a body that may be absent (release is often
// posted without one). An empty body leaves dst untouched.
func readOptionalJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, DefaultMaxBody))
	if err != nil {
		return model.BadRequest("Request body could not be read.")
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return model.BadRequest("Request body is not valid JSON for this route.")
	}
	return nil
}

// release: POST /v1/messages/{id}/release {"approve_contact":bool}
// forwards a held or stored only message now. It works while locked (the
// forward builder reads M class rows through the mailbox key).
func (h messageHandlers) release(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	var body struct {
		ApproveContact bool `json:"approve_contact"`
	}
	if err := readOptionalJSON(w, r, &body); err != nil {
		WriteError(w, err)
		return
	}
	if err := svc.Release(r.Context(), id, body.ApproveContact); err != nil {
		WriteError(w, err)
		return
	}
	detail := "message " + id
	if body.ApproveContact {
		detail += " and contact approved"
	}
	auditLog(r.Context(), h.d, eventMessageReleased, detail)
	NoContent(w)
}

// validateAttachments checks names, content types and the 25 MiB total of
// base64 attachments before the service decodes them.
func validateAttachments(atts []model.ComposeAttachment, fields map[string]string) {
	var total int64
	for i, a := range atts {
		key := "attachments[" + strconv.Itoa(i) + "]"
		if strings.TrimSpace(a.Base64) == "" {
			fields[key+".base64"] = "required"
			continue
		}
		n := base64.StdEncoding.DecodedLen(len(a.Base64))
		total += int64(n)
		if strings.TrimSpace(a.Name) == "" {
			fields[key+".name"] = "required"
		}
	}
	if total > int64(mail.MaxMessageBytes) {
		fields["attachments"] = "total size exceeds 25 MiB"
	}
}

// reply: POST /v1/messages/{id}/reply sends from the alias to the message's
// contact with In-Reply-To and References (compose builder, section 7.8).
func (h messageHandlers) reply(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	var req model.ReplyRequest
	if err := ReadJSONMax(w, r, &req, composeMaxBody); err != nil {
		WriteError(w, err)
		return
	}
	fields := map[string]string{}
	if strings.TrimSpace(req.Text) == "" && strings.TrimSpace(req.HTML) == "" {
		fields["text"] = "text or html is required"
	}
	validateAttachments(req.Attachments, fields)
	if len(fields) > 0 {
		WriteError(w, model.Invalid(fields))
		return
	}
	res, err := svc.Reply(r.Context(), id, req)
	if err != nil {
		WriteError(w, err)
		return
	}
	auditLog(r.Context(), h.d, eventMessageReplied, "message "+id+" outbox "+res.OutboxID)
	WriteJSON(w, http.StatusCreated, res)
}

// normalizeRecipients lowercases and validates a recipient list, dropping
// blanks. Invalid entries are reported under field.
func normalizeRecipients(list []string, field string, fields map[string]string) []string {
	out := make([]string, 0, len(list))
	seen := map[string]bool{}
	for _, a := range list {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		n := mail.NormalizeAddress(a)
		if n == "" {
			fields[field] = "invalid address " + mail.StripCRLF(a)
			continue
		}
		if seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out
}

// send: POST /v1/messages/send composes a new message from an alias. At
// most 10 recipients across to and cc, 25 MiB of attachments, every header
// value CR and LF stripped.
func (h messageHandlers) send(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	var req model.SendRequest
	if err := ReadJSONMax(w, r, &req, composeMaxBody); err != nil {
		WriteError(w, err)
		return
	}
	fields := map[string]string{}
	req.AliasID = strings.TrimSpace(req.AliasID)
	if req.AliasID == "" {
		fields["alias_id"] = "required"
	}
	req.To = normalizeRecipients(req.To, "to", fields)
	req.Cc = normalizeRecipients(req.Cc, "cc", fields)
	if len(req.To) == 0 && fields["to"] == "" {
		fields["to"] = "at least one recipient is required"
	}
	if len(req.To)+len(req.Cc) > mail.MaxRecipients {
		fields["to"] = "at most 10 recipients"
	}
	req.Subject = mail.StripCRLF(strings.TrimSpace(req.Subject))
	if strings.TrimSpace(req.Text) == "" && strings.TrimSpace(req.HTML) == "" {
		fields["text"] = "text or html is required"
	}
	validateAttachments(req.Attachments, fields)
	if len(fields) > 0 {
		WriteError(w, model.Invalid(fields))
		return
	}
	res, err := svc.Send(r.Context(), req)
	if err != nil {
		if errors.Is(err, mail.ErrTooManyRecipients) || errors.Is(err, mail.ErrNoRecipients) || errors.Is(err, mail.ErrBadAddress) {
			WriteError(w, model.Invalid(map[string]string{"to": err.Error()}))
			return
		}
		if errors.Is(err, mail.ErrTooLarge) || errors.Is(err, mail.ErrAttachmentTooLarge) {
			WriteError(w, model.Invalid(map[string]string{"attachments": err.Error()}))
			return
		}
		WriteError(w, err)
		return
	}
	auditLog(r.Context(), h.d, eventMessageSent, "alias "+req.AliasID+" outbox "+res.OutboxID+" to "+strconv.Itoa(len(req.To)+len(req.Cc))+" recipients")
	WriteJSON(w, http.StatusCreated, res)
}
