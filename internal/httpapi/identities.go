package httpapi

// Identity routes of docs/SPEC.md section 6. The identity service owns the
// rows; this file orchestrates the alias side: creation after
// identity.Create when want includes "email", burn and recreate on
// generate email, alias delete and restore alongside the identity's.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/SwathiMystery/veil/internal/identity"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
	"github.com/SwathiMystery/veil/internal/vault"
)

func init() { Register(AreaFunc(registerIdentities)) }

// registerIdentities registers this file's routes.
func registerIdentities(mux *http.ServeMux, d Deps) {
	Handle(mux, d, "GET /v1/identities", S|E|C|U, identitiesList(d))
	Handle(mux, d, "POST /v1/identities", S|E|C|U, identitiesCreate(d))
	Handle(mux, d, "GET /v1/identities/{id}", S|E|C|U, identitiesGet(d))
	Handle(mux, d, "PATCH /v1/identities/{id}", S|E|C|U, identitiesPatch(d))
	Handle(mux, d, "DELETE /v1/identities/{id}", S|C, identitiesDelete(d))
	Handle(mux, d, "POST /v1/identities/{id}/restore", S|C, identitiesRestore(d))
	Handle(mux, d, "POST /v1/identities/{id}/generate", S|E|C|U, identitiesGenerate(d))
	Handle(mux, d, "GET /v1/identities/{id}/fill", S|E|U, identitiesFill(d))
	Handle(mux, d, "GET /v1/identities/{id}/totp", S|E|C|U, identitiesTOTP(d))
	Handle(mux, d, "PUT /v1/identities/{id}/totp", S|E|C|U, identitiesSetTOTP(d))
	Handle(mux, d, "DELETE /v1/identities/{id}/totp", S|E|C|U, identitiesClearTOTP(d))
	Handle(mux, d, "GET /v1/identities/{id}/otp-codes", S|E|U, identitiesOTPCodes(d))
	Handle(mux, d, "GET /v1/identities/{id}/history", S|U, identitiesHistory(d))
	Handle(mux, d, "GET /v1/identities/{id}/fields", S|U, identitiesFields(d))
	Handle(mux, d, "POST /v1/identities/{id}/fields", S|U, identitiesAddField(d))
	Handle(mux, d, "PATCH /v1/fields/{fid}", S|U, fieldsPatch(d))
	Handle(mux, d, "DELETE /v1/fields/{fid}", S|U, fieldsDelete(d))
	Handle(mux, d, "GET /v1/identities/{id}/messages", S|E|U, identitiesMessages(d))
}

// errNoIdentity and friends report missing wiring as a 500 with a clear log
// line instead of a nil pointer panic.
var (
	errNoIdentity = errors.New("httpapi: no identity service configured")
	errNoAlias    = errors.New("httpapi: no alias service configured")
	errNoMail     = errors.New("httpapi: no mail service configured")
)

// Audit events of this area.
const (
	eventIdentityCreate  = "identity_create"
	eventIdentityDelete  = "identity_delete"
	eventIdentityPurge   = "identity_purge"
	eventIdentityRestore = "identity_restore"
	eventAliasRegenerate = "alias_regenerate"
	eventFill            = "fill"
)

func logEvent(ctx context.Context, d Deps, event, detail string) {
	if d.Audit != nil {
		d.Audit.Log(ctx, ActorFrom(ctx), event, detail)
	}
}

// identityListEnvelope is the section 6 list shape plus the registrable
// domain of ?host= for the extension.
type identityListEnvelope struct {
	Items      []model.IdentityItem `json:"items"`
	NextCursor string               `json:"next_cursor"`
	Site       string               `json:"site,omitempty"`
}

// identitiesList is GET /v1/identities.
func identitiesList(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Identity == nil {
			WriteError(w, errNoIdentity)
			return
		}
		qs := r.URL.Query()
		q := model.IdentityQuery{
			Q:       strings.TrimSpace(qs.Get("q")),
			Host:    strings.TrimSpace(qs.Get("host")),
			TopHost: strings.TrimSpace(qs.Get("top_host")),
			Deleted: QueryBool(r, "deleted", false),
			Limit:   Limit(r),
			Cursor:  Cursor(r),
		}
		if fav := strings.TrimSpace(qs.Get("favorite")); fav != "" {
			b := QueryBool(r, "favorite", false)
			q.Favorite = &b
		}
		items, next, err := d.Identity.List(r.Context(), q)
		if err != nil {
			WriteError(w, err)
			return
		}
		if items == nil {
			items = []model.IdentityItem{}
		}
		env := identityListEnvelope{Items: items, NextCursor: next}
		if q.Host != "" {
			env.Site = vault.SiteKey(q.Host)
		}
		WriteJSON(w, http.StatusOK, env)
	}
}

// identityCreateBody is the section 6 create body plus the optional typed
// username and password the extension's autosave bar sends.
type identityCreateBody struct {
	model.IdentityCreate
	Username *string `json:"username"`
	Password *string `json:"password"`
}

// identitiesCreate is POST /v1/identities: identity row, then the alias
// when want includes "email" (the alias service pushes the backend rule and
// queues cf_sync_alias on failure), then the optional typed credentials.
// An alias failure removes the half created identity so the client can
// retry cleanly.
func identitiesCreate(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body identityCreateBody
		if err := ReadJSON(w, r, &body); err != nil {
			WriteError(w, err)
			return
		}
		if d.Identity == nil {
			WriteError(w, errNoIdentity)
			return
		}
		for _, want := range body.Want {
			switch want {
			case identity.WantEmail, identity.WantUsername, identity.WantPassword:
			default:
				WriteError(w, model.Invalid(map[string]string{"want": "entries must be email, username or password"}))
				return
			}
		}
		ctx := r.Context()
		det, err := d.Identity.Create(ctx, body.IdentityCreate)
		if err != nil {
			WriteError(w, err)
			return
		}
		if identity.WantsEmail(body.Want) {
			if d.Alias == nil {
				_ = d.Identity.Delete(ctx, det.ID, true)
				WriteError(w, errNoAlias)
				return
			}
			_, err := d.Alias.Create(ctx, model.AliasCreate{
				IdentityID:    det.ID,
				DomainID:      body.DomainID,
				Format:        body.AliasFormat,
				DestinationID: body.DestinationID,
			})
			if err != nil {
				if derr := d.Identity.Delete(ctx, det.ID, true); derr != nil && d.Logger != nil {
					d.Logger.Warn("identity create: rollback", "id", det.ID, "err", derr)
				}
				WriteError(w, aliasCreateErr(err))
				return
			}
		}
		if body.Username != nil || body.Password != nil {
			if _, err := d.Identity.Update(ctx, det.ID, model.IdentityPatch{Username: body.Username, Password: body.Password}); err != nil {
				WriteError(w, err)
				return
			}
		}
		full, err := d.Identity.Get(ctx, det.ID)
		if err != nil {
			WriteError(w, err)
			return
		}
		logEvent(ctx, d, eventIdentityCreate, "identity "+det.ID)
		WriteJSON(w, http.StatusCreated, full)
	}
}

// aliasCreateErr maps the alias service's "no domain configured" validation
// to the 409 no_domain of section 6; everything else passes through.
func aliasCreateErr(err error) error {
	var me *model.Error
	if errors.As(err, &me) && me.Status == http.StatusUnprocessableEntity {
		if msg, ok := me.Fields["domain_id"]; ok && strings.Contains(msg, "no default domain") {
			return model.Conflict("no_domain", "Add an email domain before creating aliases.")
		}
	}
	return err
}

// identitiesGet is GET /v1/identities/{id}.
func identitiesGet(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Identity == nil {
			WriteError(w, errNoIdentity)
			return
		}
		det, err := d.Identity.Get(r.Context(), r.PathValue("id"))
		if err != nil {
			WriteError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, det)
	}
}

// identitiesPatch is PATCH /v1/identities/{id}.
func identitiesPatch(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var patch model.IdentityPatch
		if err := ReadJSON(w, r, &patch); err != nil {
			WriteError(w, err)
			return
		}
		if d.Identity == nil {
			WriteError(w, errNoIdentity)
			return
		}
		det, err := d.Identity.Update(r.Context(), r.PathValue("id"), patch)
		if err != nil {
			WriteError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, det)
	}
}

// aliasOf asks the alias service for the identity's alias in the wanted
// state (deleted or live); nil when there is none or no alias service.
func aliasOf(ctx context.Context, d Deps, identityID string, deleted bool) (*model.AliasView, error) {
	if d.Alias == nil {
		return nil, nil
	}
	views, err := d.Alias.List(ctx, model.AliasQuery{IdentityID: identityID})
	if err != nil {
		return nil, err
	}
	for i := range views {
		if (views[i].Status == model.AliasDeleted) == deleted {
			return &views[i], nil
		}
	}
	return nil, nil
}

// aliasPurger is the optional purge entry point of the alias service
// (*alias.Service.Purge): burn the address, delete the row and tell the
// backend with purge set, so a Cloudflare rule kept as a drop rule by the
// soft delete is removed instead of leaking a slot. The Deps.Alias contract
// does not carry it, so the handler asserts for it.
type aliasPurger interface {
	Purge(ctx context.Context, a *model.Alias) error
}

// purgeAlias runs the backend aware purge of alias id when the alias
// service and a store are present. An alias row that is already gone is
// not an error.
func purgeAlias(ctx context.Context, d Deps, id string) error {
	p, ok := d.Alias.(aliasPurger)
	if !ok || d.Store == nil {
		return nil
	}
	row, err := store.GetAlias(ctx, d.Store.DB, id)
	if err != nil {
		if store.IsNoRows(err) {
			return nil
		}
		return err
	}
	return p.Purge(ctx, row)
}

// identitiesDelete is DELETE /v1/identities/{id}: the alias is deleted
// first (status deleted, backend told), then the identity is soft deleted
// or, with ?purge=1 from a session, removed at once with its addresses
// burned. On purge the alias, whether just deleted or deleted earlier, is
// purged through the alias service before the identity row goes, so the
// backend hears DeleteAlias with purge set rather than losing the row to
// the ON DELETE CASCADE.
func identitiesDelete(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Identity == nil {
			WriteError(w, errNoIdentity)
			return
		}
		purge := QueryBool(r, "purge", false)
		if purge {
			if p, _ := PrincipalFrom(r.Context()); p.Kind != KindSession {
				WriteError(w, model.ErrForbidden)
				return
			}
		}
		ctx := r.Context()
		id := r.PathValue("id")
		if _, err := d.Identity.Get(ctx, id); err != nil {
			WriteError(w, err)
			return
		}
		a, err := aliasOf(ctx, d, id, false)
		if err != nil {
			WriteError(w, err)
			return
		}
		if a != nil {
			if err := d.Alias.Delete(ctx, a.ID); err != nil && !errors.Is(err, model.ErrConflict) {
				WriteError(w, err)
				return
			}
		}
		if purge {
			if a == nil {
				if a, err = aliasOf(ctx, d, id, true); err != nil {
					WriteError(w, err)
					return
				}
			}
			if a != nil {
				if err := purgeAlias(ctx, d, a.ID); err != nil {
					WriteError(w, err)
					return
				}
			}
		}
		if err := d.Identity.Delete(ctx, id, purge); err != nil {
			WriteError(w, err)
			return
		}
		if purge {
			logEvent(ctx, d, eventIdentityPurge, "identity "+id)
		} else {
			logEvent(ctx, d, eventIdentityDelete, "identity "+id)
		}
		NoContent(w)
	}
}

// identitiesRestore is POST /v1/identities/{id}/restore: identity first,
// then the alias when it is still within its window and not burned.
func identitiesRestore(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Identity == nil {
			WriteError(w, errNoIdentity)
			return
		}
		ctx := r.Context()
		id := r.PathValue("id")
		det, err := d.Identity.Restore(ctx, id)
		if err != nil {
			WriteError(w, err)
			return
		}
		a, err := aliasOf(ctx, d, id, true)
		if err != nil {
			WriteError(w, err)
			return
		}
		if a != nil {
			if _, err := d.Alias.Restore(ctx, a.ID); err != nil {
				if !errors.Is(err, model.ErrConflict) {
					WriteError(w, err)
					return
				}
				if d.Logger != nil {
					d.Logger.Info("identity restore: alias not restored", "id", id, "err", err)
				}
			}
			if det, err = d.Identity.Get(ctx, id); err != nil {
				WriteError(w, err)
				return
			}
		}
		logEvent(ctx, d, eventIdentityRestore, "identity "+id)
		WriteJSON(w, http.StatusOK, det)
	}
}

// generateValue is the body of POST /v1/identities/{id}/generate.
type generateValue struct {
	Value string `json:"value"`
}

// aliasRegenOptions are the optional options of generate for the email
// field; absent values are taken from the alias being replaced.
type aliasRegenOptions struct {
	DomainID      string `json:"domain_id"`
	Format        string `json:"format"`
	DestinationID string `json:"destination_id"`
}

// identitiesGenerate is POST /v1/identities/{id}/generate. Username and
// password are the identity service's; email burns the current alias
// (status deleted and an immediate burned_address row) and creates a new one
// through the alias service.
func identitiesGenerate(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req model.GenerateRequest
		if err := ReadJSON(w, r, &req); err != nil {
			WriteError(w, err)
			return
		}
		if d.Identity == nil {
			WriteError(w, errNoIdentity)
			return
		}
		ctx := r.Context()
		id := r.PathValue("id")
		value, err := d.Identity.Generate(ctx, id, req)
		if err != nil {
			if !errors.Is(err, identity.ErrAliasField) {
				WriteError(w, err)
				return
			}
			value, err = regenerateAlias(ctx, d, id, req.Options)
			if err != nil {
				WriteError(w, aliasCreateErr(err))
				return
			}
			logEvent(ctx, d, eventAliasRegenerate, "identity "+id)
		}
		WriteJSON(w, http.StatusOK, generateValue{value})
	}
}

// regenerateAlias replaces the identity's alias and returns the new address.
func regenerateAlias(ctx context.Context, d Deps, identityID string, raw json.RawMessage) (string, error) {
	if d.Alias == nil {
		return "", errNoAlias
	}
	var opts aliasRegenOptions
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &opts); err != nil {
			return "", model.BadRequest("options must be an object with domain_id, format and destination_id.")
		}
	}
	create := model.AliasCreate{
		IdentityID:    identityID,
		DomainID:      opts.DomainID,
		Format:        opts.Format,
		DestinationID: opts.DestinationID,
	}
	views, err := d.Alias.List(ctx, model.AliasQuery{IdentityID: identityID})
	if err != nil {
		return "", err
	}
	for i := range views {
		old := &views[i]
		if old.Status == model.AliasDeleted {
			continue
		}
		if create.DestinationID == "" {
			create.DestinationID = old.DestinationID
		}
		if create.Format == "" && old.Format != model.AliasFormatCustom {
			create.Format = old.Format
		}
		policy := old.Policy
		create.Policy = policy
		fwd := old.Forward
		create.Forward = &fwd
		if create.DomainID == "" && d.Store != nil {
			if row, err := store.GetAlias(ctx, d.Store.DB, old.ID); err == nil {
				create.DomainID = row.DomainID
			} else if !errors.Is(err, sql.ErrNoRows) {
				return "", err
			}
		}
		if err := d.Alias.Delete(ctx, old.ID); err != nil {
			return "", err
		}
		if d.Store != nil {
			if err := store.BurnAddress(ctx, d.Store.DB, old.Address, time.Now().Unix()); err != nil {
				return "", err
			}
		}
		break
	}
	view, err := d.Alias.Create(ctx, create)
	if err != nil {
		return "", err
	}
	return view.Address, nil
}

// identitiesFill is GET /v1/identities/{id}/fill.
func identitiesFill(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Identity == nil {
			WriteError(w, errNoIdentity)
			return
		}
		ctx := r.Context()
		id := r.PathValue("id")
		fill, err := d.Identity.Fill(ctx, id)
		if err != nil {
			WriteError(w, err)
			return
		}
		logEvent(ctx, d, eventFill, "identity "+id)
		WriteJSON(w, http.StatusOK, fill)
	}
}

// identitiesTOTP is GET /v1/identities/{id}/totp.
func identitiesTOTP(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Identity == nil {
			WriteError(w, errNoIdentity)
			return
		}
		code, err := d.Identity.TOTPCode(r.Context(), r.PathValue("id"))
		if err != nil {
			WriteError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, code)
	}
}

// identitiesSetTOTP is PUT /v1/identities/{id}/totp.
func identitiesSetTOTP(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req model.TOTPSet
		if err := ReadJSON(w, r, &req); err != nil {
			WriteError(w, err)
			return
		}
		if req.OTPAuthURI == "" && req.Secret == "" {
			WriteError(w, model.Invalid(map[string]string{"secret": "otpauth_uri or secret is required"}))
			return
		}
		if d.Identity == nil {
			WriteError(w, errNoIdentity)
			return
		}
		code, err := d.Identity.SetTOTP(r.Context(), r.PathValue("id"), req)
		if err != nil {
			WriteError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, code)
	}
}

// identitiesClearTOTP is DELETE /v1/identities/{id}/totp.
func identitiesClearTOTP(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Identity == nil {
			WriteError(w, errNoIdentity)
			return
		}
		if err := d.Identity.ClearTOTP(r.Context(), r.PathValue("id")); err != nil {
			WriteError(w, err)
			return
		}
		NoContent(w)
	}
}

// identitiesOTPCodes is GET /v1/identities/{id}/otp-codes.
func identitiesOTPCodes(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Mail == nil {
			WriteError(w, errNoMail)
			return
		}
		codes, err := d.Mail.OTPCodes(r.Context(), r.PathValue("id"))
		if err != nil {
			WriteError(w, err)
			return
		}
		WriteArray(w, codes)
	}
}

// identitiesHistory is GET /v1/identities/{id}/history.
func identitiesHistory(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Identity == nil {
			WriteError(w, errNoIdentity)
			return
		}
		hist, err := d.Identity.History(r.Context(), r.PathValue("id"))
		if err != nil {
			WriteError(w, err)
			return
		}
		WriteArray(w, hist)
	}
}

// identitiesFields is GET /v1/identities/{id}/fields.
func identitiesFields(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Identity == nil {
			WriteError(w, errNoIdentity)
			return
		}
		fields, err := d.Identity.Fields(r.Context(), r.PathValue("id"))
		if err != nil {
			WriteError(w, err)
			return
		}
		WriteArray(w, fields)
	}
}

// identitiesAddField is POST /v1/identities/{id}/fields.
func identitiesAddField(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in model.FieldInput
		if err := ReadJSON(w, r, &in); err != nil {
			WriteError(w, err)
			return
		}
		if d.Identity == nil {
			WriteError(w, errNoIdentity)
			return
		}
		f, err := d.Identity.AddField(r.Context(), r.PathValue("id"), in)
		if err != nil {
			WriteError(w, err)
			return
		}
		WriteJSON(w, http.StatusCreated, f)
	}
}

// fieldsPatch is PATCH /v1/fields/{fid}.
func fieldsPatch(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var patch model.FieldPatch
		if err := ReadJSON(w, r, &patch); err != nil {
			WriteError(w, err)
			return
		}
		if d.Identity == nil {
			WriteError(w, errNoIdentity)
			return
		}
		f, err := d.Identity.UpdateField(r.Context(), r.PathValue("fid"), patch)
		if err != nil {
			WriteError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, f)
	}
}

// fieldsDelete is DELETE /v1/fields/{fid}.
func fieldsDelete(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Identity == nil {
			WriteError(w, errNoIdentity)
			return
		}
		if err := d.Identity.DeleteField(r.Context(), r.PathValue("fid")); err != nil {
			WriteError(w, err)
			return
		}
		NoContent(w)
	}
}

// identitiesMessages is GET /v1/identities/{id}/messages: the inbox subset
// of this identity's alias, in the list envelope of GET /v1/messages.
func identitiesMessages(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Mail == nil {
			WriteError(w, errNoMail)
			return
		}
		items, next, err := d.Mail.Messages(r.Context(), model.MessageQuery{
			IdentityID: r.PathValue("id"),
			Limit:      Limit(r),
			Cursor:     Cursor(r),
		})
		if err != nil {
			WriteError(w, err)
			return
		}
		WriteList(w, items, next)
	}
}
