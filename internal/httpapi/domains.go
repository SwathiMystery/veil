package httpapi

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/idna"

	"github.com/SwathiMystery/veil/internal/backend"
	"github.com/SwathiMystery/veil/internal/backend/cloudflare"
	"github.com/SwathiMystery/veil/internal/backend/native"
	"github.com/SwathiMystery/veil/internal/dns"
	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/mail"
	"github.com/SwathiMystery/veil/internal/mail/egress"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/ratelimit"
	"github.com/SwathiMystery/veil/internal/store"
	"github.com/SwathiMystery/veil/internal/vault"
)

// Domain routes of docs/SPEC.md section 6 ("Domains, Cloudflare,
// destinations", domain half) plus BackendService, the production
// implementation of the Backends interface. The handlers only know the
// interface; BackendService joins the backend registry, the two Cloudflare
// services, the native backend, the store and the vault. destinations.go
// holds its destination half.

type domainHandlers struct{ d Deps }

func init() {
	Register(AreaFunc(func(mux *http.ServeMux, d Deps) {
		h := domainHandlers{d}
		Handle(mux, d, "GET /v1/cloudflare/zones", S|C, h.zones)
		Handle(mux, d, "GET /v1/domains", S|C, h.list)
		Handle(mux, d, "POST /v1/domains", S|C, h.create)
		Handle(mux, d, "GET /v1/domains/{id}", S|C, h.get)
		Handle(mux, d, "PATCH /v1/domains/{id}", S, h.update)
		Handle(mux, d, "DELETE /v1/domains/{id}", S|C, h.delete)
		Handle(mux, d, "GET /v1/domains/{id}/dns", S|C, h.dns)
		Handle(mux, d, "POST /v1/domains/{id}/check", S|C, h.check)
		Handle(mux, d, "POST /v1/domains/{id}/reconcile", S|C, h.reconcile)
		// Deferred to R2 by SCOPE_R1.md.
		Handle(mux, d, "POST /v1/domains/{id}/import-unmanaged", S|U, NotImplemented)
		Handle(mux, d, "POST /v1/domains/{id}/dkim/rotate", S, NotImplemented)
		Handle(mux, d, "GET /v1/domains/{id}/worker", S|C, h.worker)
		Handle(mux, d, "POST /v1/domains/{id}/worker-secret", S, h.workerSecret)
	}))
}

func (h domainHandlers) svc(w http.ResponseWriter) (Backends, bool) {
	if h.d.Backends == nil {
		WriteError(w, notConfigured)
		return nil, false
	}
	return h.d.Backends, true
}

// zones: GET /v1/cloudflare/zones.
func (h domainHandlers) zones(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	zones, err := svc.Zones(r.Context())
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteArray(w, zones)
}

// list: GET /v1/domains returns a bare array.
func (h domainHandlers) list(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	items, err := svc.Domains(r.Context())
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteArray(w, items)
}

// create: POST /v1/domains.
func (h domainHandlers) create(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	var req model.DomainCreate
	if err := ReadJSON(w, r, &req); err != nil {
		WriteError(w, err)
		return
	}
	fields := map[string]string{}
	var valid bool
	if req.Name, valid = NormalizeDomainName(req.Name); !valid {
		fields["name"] = "a valid domain name is required"
	}
	req.Backend = strings.ToLower(strings.TrimSpace(req.Backend))
	switch req.Backend {
	case model.BackendCloudflareRules, model.BackendCloudflareWorker, model.BackendNativeSMTP:
	default:
		fields["backend"] = "must be cloudflare_rules, cloudflare_worker or native_smtp"
	}
	if req.ReplyDomain = strings.TrimSpace(req.ReplyDomain); req.ReplyDomain != "" {
		if req.ReplyDomain, valid = NormalizeDomainName(req.ReplyDomain); !valid {
			fields["reply_domain"] = "a valid domain name is required"
		}
	}
	req.CatchAll = strings.ToLower(strings.TrimSpace(req.CatchAll))
	switch req.CatchAll {
	case "", model.CatchAllReject, model.CatchAllAutoCreate:
	default:
		fields["catch_all"] = "must be reject or auto_create"
	}
	req.CFZoneID = strings.TrimSpace(req.CFZoneID)
	if len(fields) > 0 {
		WriteError(w, model.Invalid(fields))
		return
	}
	created, err := svc.CreateDomain(r.Context(), req)
	if err != nil {
		WriteError(w, err)
		return
	}
	auditLog(r.Context(), h.d, eventDomainCreated, "domain "+created.Domain.Name+" ("+created.Domain.Backend+")")
	WriteJSON(w, http.StatusCreated, created)
}

// get: GET /v1/domains/{id}.
func (h domainHandlers) get(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	dom, err := svc.Domain(r.Context(), id)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, dom)
}

// update: PATCH /v1/domains/{id}.
func (h domainHandlers) update(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	var patch model.DomainPatch
	if err := ReadJSON(w, r, &patch); err != nil {
		WriteError(w, err)
		return
	}
	if patch.CatchAll == nil && patch.CatchAllRegex == nil && patch.ReplyDomain == nil && patch.Backend == nil {
		WriteError(w, model.BadRequest("Nothing to update."))
		return
	}
	fields := map[string]string{}
	if patch.CatchAll != nil {
		v := strings.ToLower(strings.TrimSpace(*patch.CatchAll))
		patch.CatchAll = &v
		if v != model.CatchAllReject && v != model.CatchAllAutoCreate {
			fields["catch_all"] = "must be reject or auto_create"
		}
	}
	if patch.CatchAllRegex != nil {
		v := strings.TrimSpace(*patch.CatchAllRegex)
		patch.CatchAllRegex = &v
		if v != "" {
			if len(v) > 200 {
				fields["catch_all_regex"] = "at most 200 characters"
			} else if _, err := regexp.Compile(v); err != nil {
				fields["catch_all_regex"] = "not a valid regular expression"
			}
		}
	}
	if patch.ReplyDomain != nil {
		v, valid := NormalizeDomainName(*patch.ReplyDomain)
		if !valid {
			fields["reply_domain"] = "a valid domain name is required"
		}
		patch.ReplyDomain = &v
	}
	if patch.Backend != nil {
		v := strings.ToLower(strings.TrimSpace(*patch.Backend))
		patch.Backend = &v
		if v != model.BackendCloudflareRules && v != model.BackendCloudflareWorker && v != model.BackendNativeSMTP {
			fields["backend"] = "must be cloudflare_rules, cloudflare_worker or native_smtp"
		}
	}
	if len(fields) > 0 {
		WriteError(w, model.Invalid(fields))
		return
	}
	dom, err := svc.UpdateDomain(r.Context(), id, patch)
	if err != nil {
		WriteError(w, err)
		return
	}
	auditLog(r.Context(), h.d, eventDomainUpdated, "domain "+dom.Name)
	WriteJSON(w, http.StatusOK, dom)
}

// delete: DELETE /v1/domains/{id}; 409 aliases_exist while aliases remain.
func (h domainHandlers) delete(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	if err := svc.DeleteDomain(r.Context(), id); err != nil {
		WriteError(w, err)
		return
	}
	auditLog(r.Context(), h.d, eventDomainDeleted, "domain "+id)
	NoContent(w)
}

func (h domainHandlers) dnsChecks(w http.ResponseWriter, r *http.Request, live bool) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	checks, err := svc.DNS(r.Context(), id, live)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteArray(w, checks)
}

// dns: GET /v1/domains/{id}/dns (cached lookups).
func (h domainHandlers) dns(w http.ResponseWriter, r *http.Request) { h.dnsChecks(w, r, false) }

// check: POST /v1/domains/{id}/check (live lookups).
func (h domainHandlers) check(w http.ResponseWriter, r *http.Request) { h.dnsChecks(w, r, true) }

// reconcile: POST /v1/domains/{id}/reconcile.
func (h domainHandlers) reconcile(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	rep, err := svc.Reconcile(r.Context(), id)
	if err != nil {
		WriteError(w, err)
		return
	}
	if rep.Unmanaged == nil {
		rep.Unmanaged = []model.UnmanagedRule{}
	}
	if rep.Missing == nil {
		rep.Missing = []string{}
	}
	auditLog(r.Context(), h.d, eventDomainReconciled, fmt.Sprintf("domain %s managed %d repaired %d", id, rep.Managed, rep.Repaired))
	WriteJSON(w, http.StatusOK, rep)
}

// worker: GET /v1/domains/{id}/worker.
func (h domainHandlers) worker(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	b, err := svc.Worker(r.Context(), id)
	if err != nil {
		WriteError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, b)
}

// workerSecretBody is POST /v1/domains/{id}/worker-secret.
type workerSecretBody struct {
	WorkerSecret string `json:"worker_secret"`
}

// workerSecret: POST /v1/domains/{id}/worker-secret rotates the secret and
// shows the new value once.
func (h domainHandlers) workerSecret(w http.ResponseWriter, r *http.Request) {
	svc, ok := h.svc(w)
	if !ok {
		return
	}
	id := pathID(r, "id")
	if id == "" {
		WriteError(w, model.ErrNotFound)
		return
	}
	secret, err := svc.RotateWorkerSecret(r.Context(), id)
	if err != nil {
		WriteError(w, err)
		return
	}
	auditLog(r.Context(), h.d, eventWorkerSecretRotated, "domain "+id)
	WriteJSON(w, http.StatusOK, workerSecretBody{WorkerSecret: secret})
}

// domainLabel matches one DNS label after IDNA encoding.
var domainLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// NormalizeDomainName lowercases a domain, drops a trailing dot, encodes
// IDNA labels to ASCII and validates the result: at least two labels, each a
// valid LDH label, at most 253 characters. ok is false when it is not a
// usable mail domain.
func NormalizeDomainName(name string) (string, bool) {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if name == "" || len(name) > 253 {
		return name, false
	}
	ascii, err := idna.Lookup.ToASCII(name)
	if err != nil {
		return name, false
	}
	labels := strings.Split(ascii, ".")
	if len(labels) < 2 {
		return ascii, false
	}
	for _, l := range labels {
		if !domainLabel.MatchString(l) {
			return ascii, false
		}
	}
	return ascii, true
}

// Errors of the domain service.
var (
	errDomainExists      = model.Conflict("domain_exists", "This domain is already configured.")
	errAliasesExist      = model.Conflict("aliases_exist", "Delete or purge the aliases of this domain first.")
	errNotWorkerMode     = model.Conflict("not_worker_mode", "This domain does not use the Cloudflare worker backend.")
	errBackendFamily     = model.Invalid(map[string]string{"backend": "a domain can only switch between the two Cloudflare modes"})
	errZoneRequired      = model.Invalid(map[string]string{"cf_zone_id": "no Cloudflare zone matches this domain; pass cf_zone_id"})
	errCatchAllUnsupport = model.Invalid(map[string]string{"catch_all": "this backend cannot auto-create aliases"})
)

// BackendOptions wire BackendService. Store, Vault and Registry are
// required. Rules and Worker are the two Cloudflare services returned by
// cloudflare.Register (nil disables Cloudflare routes with 409
// cf_token_missing); Native is the native_smtp backend. Outbox mails
// destination verification codes (nil: codes are not sent). Healthy is the
// outbox hook that clears a destination's bounce state and kicks paused
// forwards; nil falls back to the store update alone.
type BackendOptions struct {
	Store    *store.Store
	Vault    *vault.Vault
	Registry *backend.Registry
	Rules    *cloudflare.Service
	Worker   *cloudflare.Service
	Native   *native.Backend
	// Verifier issues and checks destination codes; native.NewVerifier(Vault)
	// when nil.
	Verifier *native.Verifier
	Outbox   egress.Queue
	Healthy  func(ctx context.Context, destID string) error
	// Limits supplies DestCodeSend (3 sends per hour per address);
	// ratelimit.Default() when nil.
	Limits *ratelimit.Limits
	Logger *slog.Logger
	Now    func() time.Time
}

// BackendService implements Backends over the backend registry, the
// Cloudflare and native services, the store and the vault.
type BackendService struct {
	o BackendOptions
}

// NewBackendService validates the options and returns the service.
func NewBackendService(o BackendOptions) (*BackendService, error) {
	if o.Store == nil {
		return nil, errors.New("httpapi: BackendOptions.Store is required")
	}
	if o.Vault == nil {
		return nil, errors.New("httpapi: BackendOptions.Vault is required")
	}
	if o.Registry == nil {
		return nil, errors.New("httpapi: BackendOptions.Registry is required")
	}
	if o.Verifier == nil {
		o.Verifier = native.NewVerifier(o.Vault)
	}
	if o.Limits == nil {
		o.Limits = ratelimit.Default()
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &BackendService{o: o}, nil
}

// Compile time check against the Deps interface.
var _ Backends = (*BackendService)(nil)

// cf returns a Cloudflare service for API calls that do not depend on the
// mode (zones, destinations). The worker service is preferred.
func (s *BackendService) cf() *cloudflare.Service {
	if s.o.Worker != nil {
		return s.o.Worker
	}
	return s.o.Rules
}

// cfFor returns the Cloudflare service matching a domain's mode.
func (s *BackendService) cfFor(backendName string) *cloudflare.Service {
	switch backendName {
	case model.BackendCloudflareRules:
		return s.o.Rules
	case model.BackendCloudflareWorker:
		return s.o.Worker
	}
	return nil
}

func isCloudflare(backendName string) bool {
	return backendName == model.BackendCloudflareRules || backendName == model.BackendCloudflareWorker
}

func (s *BackendService) loadDomain(ctx context.Context, id string) (*model.Domain, error) {
	dom, err := store.GetDomain(ctx, s.o.Store.DB, id)
	if err != nil {
		if store.IsNoRows(err) {
			return nil, model.NotFound("domain")
		}
		return nil, err
	}
	return dom, nil
}

func (s *BackendService) caps(backendName string) backend.Caps {
	b, err := s.o.Registry.Get(backendName)
	if err != nil {
		return backend.Caps{}
	}
	return b.Caps()
}

// domainView converts a row to the section 6 shape.
func (s *BackendService) domainView(dom *model.Domain) model.DomainView {
	v := model.DomainView{
		ID:            dom.ID,
		Name:          dom.Name,
		ReplyDomain:   dom.ReplyDomain,
		Backend:       dom.Backend,
		CatchAll:      dom.CatchAll,
		CatchAllRegex: dom.CatchAllRegex,
		Caps:          model.Caps(s.caps(dom.Backend)),
		DNSOK:         dom.DNSOK,
		DNSCheckedAt:  dom.DNSCheckedAt,
		CFRulesCount:  int(dom.CFRulesCount),
		DKIMSelector:  dom.DKIMSelector,
		CreatedAt:     dom.CreatedAt,
	}
	if isCloudflare(dom.Backend) {
		v.CFRulesLimit = backend.CloudflareRulesLimit
	}
	return v
}

// Zones implements Backends.
func (s *BackendService) Zones(ctx context.Context) ([]model.Zone, error) {
	cf := s.cf()
	if cf == nil {
		return nil, cloudflare.ErrTokenMissing
	}
	zones, err := cf.Zones(ctx)
	if err != nil {
		return nil, cfError(err)
	}
	return zones, nil
}

// cfError maps a Cloudflare rate limit to 429 with its Retry-After, a
// rejected token to 409 cf_token_invalid, a vanished object to 404 and any
// other API error to 502 cf_error with Cloudflare's own message; other
// errors pass through (model errors keep their status, the rest are 500).
func cfError(err error) error {
	if wait, ok := cloudflare.RetryAfter(err); ok {
		e := *model.ErrRateLimited
		e.Message = "Cloudflare is rate limiting this token. Try again shortly."
		e.RetryAfter = ratelimit.Seconds(wait)
		return &e
	}
	var ae *cloudflare.APIError
	if errors.As(err, &ae) {
		detail := cfDetail(ae)
		switch {
		case ae.Status == http.StatusUnauthorized || ae.Status == http.StatusForbidden || ae.HasCode(cfCodeBadHeaders):
			// A wrong, expired or malformed token: Cloudflare answers 401
			// or 403 (code 10000 and friends), or 400 code 6003 when the
			// Authorization header itself does not parse.
			return model.Conflict("cf_token_invalid", "Cloudflare rejected the API token ("+detail+"). Set a token with Zone Read, Email Routing Rules Edit and Email Routing Addresses Edit under Settings, Secrets.")
		case ae.Status == http.StatusNotFound:
			return model.NotFound("Cloudflare object (" + detail + ")")
		}
		return &model.Error{Status: http.StatusBadGateway, Code: "cf_error", Message: "Cloudflare answered " + detail + "."}
	}
	return err
}

// cfCodeBadHeaders is Cloudflare's error code for an Authorization header
// it cannot parse (a token with stray characters).
const cfCodeBadHeaders = 6003

// cfDetail renders the status and messages of a Cloudflare API error for a
// user facing message, without the request path.
func cfDetail(ae *cloudflare.APIError) string {
	parts := []string{"HTTP " + strconv.Itoa(ae.Status)}
	for _, m := range ae.Errors {
		if strings.TrimSpace(m.Message) != "" {
			parts = append(parts, strconv.Itoa(m.Code)+" "+mail.StripCRLF(m.Message))
		}
	}
	return strings.Join(parts, ", ")
}

// Domains implements Backends.
func (s *BackendService) Domains(ctx context.Context) ([]model.DomainView, error) {
	rows, err := store.ListDomains(ctx, s.o.Store.DB)
	if err != nil {
		return nil, err
	}
	out := make([]model.DomainView, 0, len(rows))
	for i := range rows {
		out = append(out, s.domainView(&rows[i]))
	}
	return out, nil
}

// Domain implements Backends.
func (s *BackendService) Domain(ctx context.Context, id string) (*model.DomainView, error) {
	dom, err := s.loadDomain(ctx, id)
	if err != nil {
		return nil, err
	}
	v := s.domainView(dom)
	return &v, nil
}

// pickZone finds the zone whose name is the domain or its closest parent.
func pickZone(zones []model.Zone, name string) (model.Zone, bool) {
	var best model.Zone
	found := false
	for _, z := range zones {
		zn := strings.ToLower(strings.TrimSuffix(z.Name, "."))
		if zn == "" {
			continue
		}
		if name == zn || strings.HasSuffix(name, "."+zn) {
			if !found || len(zn) > len(best.Name) {
				best, found = z, true
			}
		}
	}
	return best, found
}

// CreateDomain implements Backends: validates, resolves the Cloudflare zone
// and enables Email Routing when needed, generates the DKIM key (every
// backend; the relay may sign for us but the key costs nothing) and, in
// worker mode, the worker secret, then writes the row. Worker mode points
// the zone catch-all at the worker after the commit; a provider failure
// there is logged, shows up in the DNS checklist and is repaired by
// reconcile.
func (s *BackendService) CreateDomain(ctx context.Context, req model.DomainCreate) (*model.DomainCreated, error) {
	name, ok := NormalizeDomainName(req.Name)
	if !ok {
		return nil, model.Invalid(map[string]string{"name": "a valid domain name is required"})
	}
	b, err := s.o.Registry.Get(req.Backend)
	if err != nil {
		return nil, model.Invalid(map[string]string{"backend": "unknown or unavailable backend"})
	}
	caps := b.Caps()
	reply := name
	if req.ReplyDomain != "" {
		if reply, ok = NormalizeDomainName(req.ReplyDomain); !ok {
			return nil, model.Invalid(map[string]string{"reply_domain": "a valid domain name is required"})
		}
	}
	catchAll := req.CatchAll
	if catchAll == "" {
		catchAll = model.CatchAllReject
	}
	if catchAll != model.CatchAllReject && catchAll != model.CatchAllAutoCreate {
		return nil, model.Invalid(map[string]string{"catch_all": "must be reject or auto_create"})
	}
	if catchAll == model.CatchAllAutoCreate && !caps.CatchAll {
		return nil, errCatchAllUnsupport
	}
	if _, err := store.GetDomainByName(ctx, s.o.Store.DB, name); err == nil {
		return nil, errDomainExists
	} else if !store.IsNoRows(err) {
		return nil, err
	}
	dom := &model.Domain{
		ID:          ids.New(),
		Name:        name,
		ReplyDomain: reply,
		Backend:     req.Backend,
		CatchAll:    catchAll,
		CFZoneID:    strings.TrimSpace(req.CFZoneID),
		CreatedAt:   s.o.Now().Unix(),
	}
	created := &model.DomainCreated{}
	if isCloudflare(req.Backend) {
		cf := s.cfFor(req.Backend)
		if cf == nil {
			return nil, cloudflare.ErrTokenMissing
		}
		if dom.CFZoneID == "" {
			zones, err := cf.Zones(ctx)
			if err != nil {
				return nil, cfError(err)
			}
			z, found := pickZone(zones, name)
			if !found {
				return nil, errZoneRequired
			}
			dom.CFZoneID = z.ZoneID
		}
		if _, err := cf.EnsureRouting(ctx, dom.CFZoneID); err != nil {
			return nil, cfError(err)
		}
		if req.Backend == model.BackendCloudflareWorker {
			raw, shown, err := cloudflare.NewWorkerSecret()
			if err != nil {
				return nil, err
			}
			blob, err := s.o.Vault.EncS("domain", dom.ID, "worker_secret_senc", raw)
			if err != nil {
				return nil, fmt.Errorf("httpapi: encrypt worker secret: %w", err)
			}
			dom.WorkerSecretSenc = blob
			created.WorkerSecret = shown
		}
	}
	key, err := native.GenerateDKIM(native.DefaultSelector)
	if err != nil {
		return nil, fmt.Errorf("httpapi: generate DKIM key: %w", err)
	}
	priv, err := s.o.Vault.EncS("domain", dom.ID, "dkim_priv_senc", key.PrivateDER)
	if err != nil {
		return nil, fmt.Errorf("httpapi: encrypt DKIM key: %w", err)
	}
	dom.DKIMSelector = key.Selector
	dom.DKIMPrivSenc = priv
	dom.DKIMPubTXT = key.PublicTXT
	created.DKIMRecord = &model.DNSRecord{Name: key.RecordName(name), Value: key.PublicTXT}

	err = s.o.Store.Tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM domain`).Scan(&n); err != nil {
			return fmt.Errorf("httpapi: count domains: %w", err)
		}
		if err := store.InsertDomain(ctx, tx, dom); err != nil {
			return err
		}
		if n == 0 {
			// The first domain is the default for new aliases. The alias
			// service derives it when the setting is unset; writing it here
			// keeps the setting explicit from the start without clobbering
			// a value the user set.
			if _, ok, err := store.GetSetting(ctx, tx, model.SettingDefaultDomainID); err != nil {
				return err
			} else if !ok {
				return store.SetSetting(ctx, tx, model.SettingDefaultDomainID, dom.ID)
			}
		}
		return nil
	})
	if err != nil {
		if store.IsUnique(err) {
			return nil, errDomainExists
		}
		return nil, err
	}
	if req.Backend == model.BackendCloudflareWorker {
		if _, err := s.o.Worker.SetupWorker(ctx, dom); err != nil {
			s.o.Logger.Warn("worker catch-all setup failed; run reconcile", "domain", name, "err", err)
		}
	}
	created.Domain = s.domainView(dom)
	return created, nil
}

// UpdateDomain implements Backends. Backend changes are limited to the two
// Cloudflare modes: rules to worker clears the per alias rules and points
// the catch-all at the worker (a worker secret is generated when missing;
// fetch it with POST worker-secret), worker to rules recreates the rules
// and fails with 409 cf_rules_limit above 200. The provider side runs
// first so a failure leaves the row untouched.
func (s *BackendService) UpdateDomain(ctx context.Context, id string, patch model.DomainPatch) (*model.DomainView, error) {
	dom, err := s.loadDomain(ctx, id)
	if err != nil {
		return nil, err
	}
	next := *dom
	if patch.Backend != nil && *patch.Backend != dom.Backend {
		if !isCloudflare(dom.Backend) || !isCloudflare(*patch.Backend) {
			return nil, errBackendFamily
		}
		next.Backend = *patch.Backend
	}
	caps := s.caps(next.Backend)
	if patch.CatchAll != nil {
		if *patch.CatchAll != model.CatchAllReject && *patch.CatchAll != model.CatchAllAutoCreate {
			return nil, model.Invalid(map[string]string{"catch_all": "must be reject or auto_create"})
		}
		next.CatchAll = *patch.CatchAll
	}
	if next.CatchAll == model.CatchAllAutoCreate && !caps.CatchAll {
		if patch.CatchAll != nil {
			return nil, errCatchAllUnsupport
		}
		next.CatchAll = model.CatchAllReject
	}
	if patch.CatchAllRegex != nil {
		if *patch.CatchAllRegex != "" {
			if _, err := regexp.Compile(*patch.CatchAllRegex); err != nil {
				return nil, model.Invalid(map[string]string{"catch_all_regex": "not a valid regular expression"})
			}
		}
		next.CatchAllRegex = *patch.CatchAllRegex
	}
	if patch.ReplyDomain != nil {
		v, ok := NormalizeDomainName(*patch.ReplyDomain)
		if !ok {
			return nil, model.Invalid(map[string]string{"reply_domain": "a valid domain name is required"})
		}
		next.ReplyDomain = v
	}
	if next.Backend != dom.Backend {
		cf := s.cfFor(next.Backend)
		if cf == nil {
			return nil, cloudflare.ErrTokenMissing
		}
		switch next.Backend {
		case model.BackendCloudflareWorker:
			if len(next.WorkerSecretSenc) == 0 {
				if _, err := cf.RotateWorkerSecret(ctx, &next); err != nil {
					return nil, cfError(err)
				}
			}
			if _, err := cf.SetupWorker(ctx, &next); err != nil {
				return nil, cfError(err)
			}
		case model.BackendCloudflareRules:
			if _, _, err := cf.SetupRules(ctx, &next); err != nil {
				return nil, cfError(err)
			}
		}
	}
	err = s.o.Store.Tx(ctx, func(tx *sql.Tx) error {
		return store.UpdateDomainSettings(ctx, tx, &next)
	})
	if err != nil {
		return nil, err
	}
	v := s.domainView(&next)
	return &v, nil
}

// DeleteDomain implements Backends: 409 aliases_exist while any alias row
// (soft deleted ones included) references the domain. When the row was the
// default_domain_id setting, the setting is cleared in the same transaction
// so alias creation does not load a dead id.
func (s *BackendService) DeleteDomain(ctx context.Context, id string) error {
	dom, err := s.loadDomain(ctx, id)
	if err != nil {
		return err
	}
	n, err := store.CountDomainAliases(ctx, s.o.Store.DB, dom.ID)
	if err != nil {
		return err
	}
	if n > 0 {
		return errAliasesExist
	}
	return s.o.Store.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.DeleteDomain(ctx, tx, dom.ID); err != nil {
			if store.IsConstraint(err) {
				return errAliasesExist
			}
			return err
		}
		cur, ok, err := store.GetSetting(ctx, tx, model.SettingDefaultDomainID)
		if err != nil {
			return err
		}
		if ok && cur == dom.ID {
			return store.DeleteSetting(ctx, tx, model.SettingDefaultDomainID)
		}
		return nil
	})
}

// required lists the checks dns_ok depends on for a domain's backend.
func (s *BackendService) required(ctx context.Context, b backend.Backend, dom *model.Domain) []string {
	switch impl := b.(type) {
	case *cloudflare.Service:
		return impl.Required(dom)
	case *native.Backend:
		req, err := impl.Required(ctx)
		if err == nil {
			return req
		}
	}
	return nil
}

// DNS implements Backends. Both forms run the backend's checks (the prober
// caches answers for a few minutes, so GET is cheap) and store dns_ok and
// dns_checked_at on the row. live is accepted for the section 6 contract;
// it changes nothing because the cache belongs to the backend.
func (s *BackendService) DNS(ctx context.Context, id string, live bool) ([]model.DNSCheck, error) {
	dom, err := s.loadDomain(ctx, id)
	if err != nil {
		return nil, err
	}
	b, err := s.o.Registry.For(dom)
	if err != nil {
		return nil, model.Conflict("backend_unavailable", "The backend of this domain is not available on this server.")
	}
	checks, err := b.DNSChecks(ctx, dom)
	if err != nil {
		return nil, cfError(err)
	}
	ok := dns.AllOK(checks, s.required(ctx, b, dom))
	if err := store.SetDomainDNS(ctx, s.o.Store.DB, dom.ID, ok, s.o.Now().Unix()); err != nil && !store.IsNoRows(err) {
		return nil, err
	}
	out := make([]model.DNSCheck, 0, len(checks))
	for _, c := range checks {
		out = append(out, model.DNSCheck{Check: c.Name, OK: c.OK, Expected: c.Expected, Found: c.Found, Help: c.Help})
	}
	return out, nil
}

// Reconcile implements Backends.
func (s *BackendService) Reconcile(ctx context.Context, id string) (*model.ReconcileReport, error) {
	dom, err := s.loadDomain(ctx, id)
	if err != nil {
		return nil, err
	}
	b, err := s.o.Registry.For(dom)
	if err != nil {
		return nil, model.Conflict("backend_unavailable", "The backend of this domain is not available on this server.")
	}
	rep, err := b.Reconcile(ctx, dom)
	if err != nil {
		return nil, cfError(err)
	}
	out := &model.ReconcileReport{Managed: rep.Managed, Repaired: rep.Repaired, Missing: rep.Missing, Unmanaged: make([]model.UnmanagedRule, 0, len(rep.Unmanaged))}
	if out.Missing == nil {
		out.Missing = []string{}
	}
	for _, u := range rep.Unmanaged {
		out.Unmanaged = append(out.Unmanaged, model.UnmanagedRule{RuleID: u.RuleID, Matcher: u.Matcher, Actions: u.Actions})
	}
	return out, nil
}

// Worker implements Backends.
func (s *BackendService) Worker(ctx context.Context, id string) (*model.WorkerBundle, error) {
	dom, err := s.loadDomain(ctx, id)
	if err != nil {
		return nil, err
	}
	if dom.Backend != model.BackendCloudflareWorker {
		return nil, errNotWorkerMode
	}
	if s.o.Worker == nil {
		return nil, cloudflare.ErrTokenMissing
	}
	return s.o.Worker.Bundle(dom), nil
}

// RotateWorkerSecret implements Backends.
func (s *BackendService) RotateWorkerSecret(ctx context.Context, id string) (string, error) {
	dom, err := s.loadDomain(ctx, id)
	if err != nil {
		return "", err
	}
	if dom.Backend != model.BackendCloudflareWorker {
		return "", errNotWorkerMode
	}
	if s.o.Worker == nil {
		return "", cloudflare.ErrTokenMissing
	}
	return s.o.Worker.RotateWorkerSecret(ctx, dom)
}
