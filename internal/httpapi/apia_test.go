package httpapi

// Shared harness for the handler tests of HTTP API A (setup_auth, vault,
// tokens, identities, generate, settings, import_export, audit_doctor):
// a small JSON schema validator over testdata/schemas, in-memory doubles
// for the services this area does not own (alias, mail, backends), and an
// environment with the real store, vault, auth, identity and settings
// services so the shapes asserted are the ones production returns.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/SwathiMystery/veil/internal/audit"
	"github.com/SwathiMystery/veil/internal/auth"
	"github.com/SwathiMystery/veil/internal/config"
	"github.com/SwathiMystery/veil/internal/crypto"
	"github.com/SwathiMystery/veil/internal/identity"
	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
	"github.com/SwathiMystery/veil/internal/vault"
)

// kdfFast is the Argon2 floor: the fastest parameters the vault accepts.
var kdfFast = map[string]any{"mem_kib": 19456, "time": 2}

// apiAAreas lists this area's register functions so a test handler holds
// exactly these routes whatever other tests did to the global registry.
func apiAAreas() []Area {
	return []Area{
		AreaFunc(registerSetupAuth), AreaFunc(registerVault), AreaFunc(registerTokens),
		AreaFunc(registerIdentities), AreaFunc(registerGenerate), AreaFunc(registerSettings),
		AreaFunc(registerImportExport), AreaFunc(registerAuditDoctor),
	}
}

// buildAPIA builds the handler from apiAAreas without touching what other
// tests registered.
func buildAPIA(cfg config.Config, d Deps) http.Handler {
	areasMu.Lock()
	saved := areas
	areas = apiAAreas()
	areasMu.Unlock()
	h := New(cfg, d)
	areasMu.Lock()
	areas = saved
	areasMu.Unlock()
	return h
}

// ---- schema validation -------------------------------------------------

var (
	schemaMu    sync.Mutex
	schemaCache = map[string]map[string]any{}
)

func loadSchema(t *testing.T, name string) map[string]any {
	t.Helper()
	schemaMu.Lock()
	defer schemaMu.Unlock()
	if s, ok := schemaCache[name]; ok {
		return s
	}
	raw, err := os.ReadFile(filepath.Join("testdata", "schemas", name))
	if err != nil {
		t.Fatalf("schema %s: %v", name, err)
	}
	var s map[string]any
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatalf("schema %s: %v", name, err)
	}
	schemaCache[name] = s
	return s
}

// checkSchema validates body against the named schema and fails the test
// with every violation.
func checkSchema(t *testing.T, name string, body []byte) {
	t.Helper()
	var v any
	if len(bytes.TrimSpace(body)) == 0 {
		v = nil
	} else if err := json.Unmarshal(body, &v); err != nil {
		t.Fatalf("schema %s: body is not JSON: %v: %s", name, err, body)
	}
	if errs := validateSchema(t, loadSchema(t, name), v, "$"); len(errs) > 0 {
		t.Fatalf("schema %s violated:\n  %s\nbody: %s", name, strings.Join(errs, "\n  "), body)
	}
}

func validateSchema(t *testing.T, s map[string]any, v any, path string) []string {
	t.Helper()
	if ref, ok := s["$ref"].(string); ok {
		return validateSchema(t, loadSchema(t, strings.TrimSuffix(ref, "#")), v, path)
	}
	var errs []string
	if ty, ok := s["type"]; ok {
		var types []string
		switch tt := ty.(type) {
		case string:
			types = []string{tt}
		case []any:
			for _, x := range tt {
				types = append(types, x.(string))
			}
		}
		if !typeMatches(types, v) {
			return []string{fmt.Sprintf("%s: want type %v, got %s", path, types, jsonType(v))}
		}
	}
	if enum, ok := s["enum"].([]any); ok {
		found := false
		for _, e := range enum {
			if reflectEqual(e, v) {
				found = true
			}
		}
		if !found {
			errs = append(errs, fmt.Sprintf("%s: %v not in enum %v", path, v, enum))
		}
	}
	switch val := v.(type) {
	case string:
		if n, ok := s["minLength"].(float64); ok && len(val) < int(n) {
			errs = append(errs, fmt.Sprintf("%s: shorter than %d", path, int(n)))
		}
		if p, ok := s["pattern"].(string); ok && !regexp.MustCompile(p).MatchString(val) {
			errs = append(errs, fmt.Sprintf("%s: %q does not match %s", path, val, p))
		}
	case map[string]any:
		props, _ := s["properties"].(map[string]any)
		if req, ok := s["required"].([]any); ok {
			for _, r := range req {
				if _, ok := val[r.(string)]; !ok {
					errs = append(errs, fmt.Sprintf("%s: missing %q", path, r))
				}
			}
		}
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			sub, known := props[k]
			if known {
				errs = append(errs, validateSchema(t, sub.(map[string]any), val[k], path+"."+k)...)
				continue
			}
			switch ap := s["additionalProperties"].(type) {
			case bool:
				if !ap {
					errs = append(errs, fmt.Sprintf("%s: unexpected property %q", path, k))
				}
			case map[string]any:
				errs = append(errs, validateSchema(t, ap, val[k], path+"."+k)...)
			}
		}
	case []any:
		if items, ok := s["items"].(map[string]any); ok {
			for i, it := range val {
				errs = append(errs, validateSchema(t, items, it, fmt.Sprintf("%s[%d]", path, i))...)
			}
		}
	}
	return errs
}

func jsonType(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case float64:
		if x == math.Trunc(x) {
			return "integer"
		}
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return "unknown"
}

func typeMatches(types []string, v any) bool {
	got := jsonType(v)
	for _, want := range types {
		if want == got || (want == "number" && got == "integer") {
			return true
		}
	}
	return false
}

func reflectEqual(a, b any) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return bytes.Equal(ja, jb)
}

// ---- service doubles -----------------------------------------------------

// aAlias is an in-memory Alias double that records calls.
type aAlias struct {
	mu        sync.Mutex
	views     map[string]*model.AliasView
	order     []string
	created   []model.AliasCreate
	deleted   []string
	restored  []string
	purged    []*model.Alias
	createErr error
}

// Purge mirrors *alias.Service.Purge: it is reached through the optional
// aliasPurger assertion when an identity is purged.
func (a *aAlias) Purge(_ context.Context, row *model.Alias) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.purged = append(a.purged, row)
	delete(a.views, row.ID)
	a.order = slices.DeleteFunc(a.order, func(id string) bool { return id == row.ID })
	return nil
}

func newAAlias() *aAlias { return &aAlias{views: map[string]*model.AliasView{}} }

func (a *aAlias) List(_ context.Context, q model.AliasQuery) ([]model.AliasView, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []model.AliasView
	for _, id := range a.order {
		v := a.views[id]
		if q.IdentityID != "" && v.IdentityID != q.IdentityID {
			continue
		}
		if q.Status != "" && v.Status != q.Status {
			continue
		}
		out = append(out, *v)
	}
	return out, nil
}

func (a *aAlias) Create(_ context.Context, req model.AliasCreate) (*model.AliasView, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.created = append(a.created, req)
	if a.createErr != nil {
		return nil, a.createErr
	}
	if req.IdentityID == "" {
		return nil, model.Invalid(map[string]string{"identity_id": "required"})
	}
	format := req.Format
	if format == "" {
		format = model.AliasFormatWords
	}
	v := &model.AliasView{
		ID: ids.New(), IdentityID: req.IdentityID, Address: "acorn.tiger" + fmt.Sprint(len(a.created)) + "@fake.test",
		Format: format, Status: model.AliasActive, Policy: model.PolicyUnrestricted, Forward: true,
		DestinationID: req.DestinationID,
	}
	if req.Policy != "" {
		v.Policy = req.Policy
	}
	if req.Forward != nil {
		v.Forward = *req.Forward
	}
	a.views[v.ID] = v
	a.order = append(a.order, v.ID)
	return v, nil
}

func (a *aAlias) Get(_ context.Context, id string) (*model.AliasView, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if v, ok := a.views[id]; ok {
		cp := *v
		return &cp, nil
	}
	return nil, model.NotFound("alias")
}

func (a *aAlias) Update(ctx context.Context, id string, _ model.AliasPatch) (*model.AliasView, error) {
	return a.Get(ctx, id)
}

func (a *aAlias) Delete(_ context.Context, id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	v, ok := a.views[id]
	if !ok {
		return model.NotFound("alias")
	}
	if v.Status == model.AliasDeleted {
		return model.Conflict("status_transition", "already deleted")
	}
	v.Status = model.AliasDeleted
	a.deleted = append(a.deleted, id)
	return nil
}

func (a *aAlias) Restore(_ context.Context, id string) (*model.AliasView, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	v, ok := a.views[id]
	if !ok {
		return nil, model.NotFound("alias")
	}
	v.Status = model.AliasActive
	a.restored = append(a.restored, id)
	cp := *v
	return &cp, nil
}

func (a *aAlias) Sync(ctx context.Context, id string) (*model.AliasView, error) {
	return a.Get(ctx, id)
}

func (a *aAlias) Preview(_ context.Context, domainID, format, site string) (string, string, error) {
	if format != "" && format != model.AliasFormatWords && format != model.AliasFormatSite && format != model.AliasFormatChars && format != model.AliasFormatUUID {
		return "", "", model.Invalid(map[string]string{"format": "must be words, site, chars or uuid"})
	}
	return "acorn.tiger42", "acorn.tiger42@fake.test", nil
}

func (a *aAlias) Contacts(context.Context, string, string) ([]model.ContactView, error) {
	return nil, nil
}
func (a *aAlias) CreateContact(context.Context, string, string, string) (*model.ContactView, error) {
	return &model.ContactView{}, nil
}
func (a *aAlias) UpdateContact(context.Context, string, model.ContactPatch) (*model.ContactView, error) {
	return &model.ContactView{}, nil
}
func (a *aAlias) DeleteContact(context.Context, string) error           { return nil }
func (a *aAlias) Requests(context.Context) ([]model.RequestView, error) { return nil, nil }
func (a *aAlias) Approve(context.Context, string) error                 { return nil }
func (a *aAlias) Block(context.Context, string) error                   { return nil }

// aMail is a Mail double with one canned message and one OTP code.
type aMail struct {
	mu       sync.Mutex
	egressTo []string
}

func (m *aMail) summary() model.MessageSummary {
	return model.MessageSummary{
		ID: "msg1", AliasID: "al1", IdentityLabel: "Acme", AliasAddress: "acorn.tiger42@fake.test",
		Contact: &model.MessageContact{Address: "news@acme.example", Name: "Acme"},
		Channel: model.ChannelEmail, Direction: model.DirectionIn, Status: model.MessageForwarded,
		Subject: "Your code is 123456", Snippet: "Your code is 123456", ReceivedAt: 1700000000,
	}
}

func (m *aMail) Messages(context.Context, model.MessageQuery) ([]model.MessageSummary, string, error) {
	return []model.MessageSummary{m.summary()}, "", nil
}
func (m *aMail) Message(_ context.Context, id string) (*model.MessageDetail, error) {
	if id != "msg1" {
		return nil, model.NotFound("message")
	}
	return &model.MessageDetail{MessageSummary: m.summary(), Text: "Your code is 123456"}, nil
}
func (m *aMail) Body(context.Context, string, model.PartRef) (*model.MessageBody, error) {
	return &model.MessageBody{}, nil
}
func (m *aMail) Raw(context.Context, string) ([]byte, error)  { return nil, nil }
func (m *aMail) MarkRead(context.Context, string, bool) error { return nil }
func (m *aMail) Delete(context.Context, string) error         { return nil }
func (m *aMail) Release(context.Context, string, bool) error  { return nil }
func (m *aMail) Reply(context.Context, string, model.ReplyRequest) (*model.SendResult, error) {
	return &model.SendResult{}, nil
}
func (m *aMail) Send(context.Context, model.SendRequest) (*model.SendResult, error) {
	return &model.SendResult{}, nil
}
func (m *aMail) OTPCodes(context.Context, string) ([]model.OTPCode, error) {
	return []model.OTPCode{{Code: "123456", ReceivedAt: 1700000000, From: "news@acme.example", MessageID: "msg1"}}, nil
}
func (m *aMail) Outbox(context.Context, string) ([]model.OutboxView, error) { return nil, nil }
func (m *aMail) RetryOutbox(context.Context, string) error                  { return nil }
func (m *aMail) DeleteOutbox(context.Context, string) error                 { return nil }
func (m *aMail) TestEgress(_ context.Context, to string) (bool, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.egressTo = append(m.egressTo, to)
	return true, "relay accepted the message", nil
}

// aBackends is a Backends double: one zone with routing enabled and a green
// DNS checklist.
type aBackends struct{}

func (aBackends) Zones(context.Context) ([]model.Zone, error) {
	return []model.Zone{{ZoneID: "zone1", Name: "fake.test", AccountID: "acct", EmailRoutingEnabled: true}}, nil
}
func (aBackends) Domains(context.Context) ([]model.DomainView, error) { return nil, nil }
func (aBackends) CreateDomain(context.Context, model.DomainCreate) (*model.DomainCreated, error) {
	return nil, model.ErrNotImplemented
}
func (aBackends) Domain(context.Context, string) (*model.DomainView, error) {
	return nil, model.NotFound("domain")
}
func (aBackends) UpdateDomain(context.Context, string, model.DomainPatch) (*model.DomainView, error) {
	return nil, model.NotFound("domain")
}
func (aBackends) DeleteDomain(context.Context, string) error { return nil }
func (aBackends) DNS(context.Context, string, bool) ([]model.DNSCheck, error) {
	return []model.DNSCheck{{Check: "mx", OK: true}, {Check: "spf", OK: true}}, nil
}
func (aBackends) Reconcile(context.Context, string) (*model.ReconcileReport, error) {
	return &model.ReconcileReport{}, nil
}
func (aBackends) Worker(context.Context, string) (*model.WorkerBundle, error) {
	return &model.WorkerBundle{}, nil
}
func (aBackends) RotateWorkerSecret(context.Context, string) (string, error) { return "", nil }
func (aBackends) Destinations(context.Context) ([]model.DestinationView, error) {
	return nil, nil
}
func (aBackends) CreateDestination(context.Context, string, string) (*model.DestinationView, error) {
	return &model.DestinationView{}, nil
}
func (aBackends) VerifyDestination(context.Context, string, string) (*model.DestinationView, error) {
	return &model.DestinationView{}, nil
}
func (aBackends) ResendDestination(context.Context, string) error { return nil }
func (aBackends) SetDefaultDestination(context.Context, string) (*model.DestinationView, error) {
	return &model.DestinationView{}, nil
}
func (aBackends) DeleteDestination(context.Context, string) error { return nil }

// ---- environment ---------------------------------------------------------

// authMode selects the credential a request carries.
type authMode int

const (
	asNobody authMode = iota
	asSession
	asCLI
	asExt
)

// env is one initialized server: temp store, real vault (set up through
// POST /v1/setup), real auth service with a session and two tokens, real
// identity and settings services, doubles for the rest.
type env struct {
	t           *testing.T
	cfg         config.Config
	st          *store.Store
	v           *vault.Vault
	svc         *auth.Service
	deps        Deps
	h           http.Handler
	alias       *aAlias
	mail        *aMail
	password    string
	recoveryKey string
	cookie      *http.Cookie
	cliToken    string
	extToken    string
	extOrigin   string
	identityID  string
	fieldID     string
	tokenID     string
	pairCode    string
	uploadID    string
	importBody  []byte
	importCT    string
	importCSV   string
}

const extOrigin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop"

// newBareEnv boots the services with an uninitialized vault; nothing is set
// up or logged in.
func newBareEnv(t *testing.T) *env { return newBareEnvWith(t, nil) }

// newBareEnvWith is newBareEnv with a hook that adjusts the configuration
// before the services are built.
func newBareEnvWith(t *testing.T, adjust func(c *config.Config)) *env {
	t.Helper()
	dir := t.TempDir()
	st, err := store.OpenDir(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	sk, _ := crypto.NewKey()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	v, err := vault.New(vault.Options{Store: st, DataDir: dir, ServiceKey: sk, Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { v.Lock(); v.WaitSweep() })
	cfg := loopbackCfg()
	cfg.DataDir = dir
	if adjust != nil {
		adjust(&cfg)
	}
	aud := audit.New(st, log)
	svc := auth.New(auth.Options{
		Store: st, Config: cfg, HMAC: v, Audit: aud, Logger: log,
		BadPassword: func(e error) bool { return errors.Is(e, vault.ErrBadPassword) },
	})
	e := &env{t: t, cfg: cfg, st: st, v: v, svc: svc, alias: newAAlias(), mail: &aMail{}, password: "correct horse battery", extOrigin: extOrigin}
	e.deps = Deps{
		Store: st, Vault: v, Auth: Authenticator{Service: svc},
		Identity: identity.New(st, v, log), Alias: e.alias, Mail: e.mail, Backends: aBackends{},
		Settings: identity.NewSettings(st, v, log), Audit: aud, Logger: log,
	}
	e.h = buildAPIA(cfg, e.deps)
	return e
}

// newEnv boots an environment and completes setup and login, then mints a
// cli token, an ext token bound to extOrigin and a cli token to revoke.
func newEnv(t *testing.T) *env {
	t.Helper()
	e := newBareEnv(t)
	rr := e.do("POST", "/v1/setup", map[string]any{"password": e.password, "kdf": kdfFast}, asNobody, nil)
	if rr.Code != 201 {
		t.Fatalf("setup: %d %s", rr.Code, rr.Body.String())
	}
	var created struct {
		RecoveryKey string `json:"recovery_key"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	e.recoveryKey = created.RecoveryKey
	e.login()
	e.mintTokens()
	return e
}

// mintTokens creates the cli and ext tokens the auth modes use and the
// spare token the DELETE /v1/tokens/{id} row revokes. Recovery cuts every
// token, so tests that recover call it again.
func (e *env) mintTokens() {
	e.t.Helper()
	ctx := context.Background()
	plain, _, err := e.svc.CreateToken(ctx, "test", "cli", model.ScopeCLI, "", 0)
	if err != nil {
		e.t.Fatal(err)
	}
	e.cliToken = plain
	plain, _, err = e.svc.CreateToken(ctx, "test", "ext", model.ScopeExt, e.extOrigin, 0)
	if err != nil {
		e.t.Fatal(err)
	}
	e.extToken = plain
	_, row, err := e.svc.CreateToken(ctx, "test", "to-revoke", model.ScopeCLI, "", 0)
	if err != nil {
		e.t.Fatal(err)
	}
	e.tokenID = row.ID
}

// login creates a session through the API and keeps its cookie.
func (e *env) login() {
	e.t.Helper()
	rr := e.do("POST", "/v1/auth/login", map[string]any{"password": e.password}, asNobody, nil)
	if rr.Code != 200 {
		e.t.Fatalf("login: %d %s", rr.Code, rr.Body.String())
	}
	for _, c := range rr.Result().Cookies() {
		if c.Name == auth.CookieName {
			e.cookie = c
		}
	}
	if e.cookie == nil {
		e.t.Fatal("login set no cookie")
	}
}

// ensureUnlocked unlocks the vault directly when a test locked it: through
// device.key when a row enabled it (no Argon2), else with the password.
func (e *env) ensureUnlocked() {
	e.t.Helper()
	if !e.v.Locked() {
		return
	}
	if err := e.v.UnlockWithDevice(context.Background()); err == nil {
		return
	}
	if err := e.v.Unlock(context.Background(), []byte(e.password)); err != nil {
		e.t.Fatalf("unlock: %v", err)
	}
}

// importUpload builds the multipart upload of csv once per env so the body
// and the Content-Type share one boundary.
func (e *env) importUpload(csv string) ([]byte, string) {
	if e.importBody == nil || e.importCSV != csv {
		e.importBody, e.importCT = multipartCSV(e.t, csv, "")
		e.importCSV = csv
	}
	return e.importBody, e.importCT
}

// do sends one request. body may be nil, a []byte (sent raw) or a value to
// marshal as JSON.
func (e *env) do(method, path string, body any, mode authMode, hdr map[string]string) *httptest.ResponseRecorder {
	e.t.Helper()
	var rd io.Reader = http.NoBody
	ct := "application/json"
	switch b := body.(type) {
	case nil:
	case []byte:
		rd = bytes.NewReader(b)
	default:
		js, err := json.Marshal(b)
		if err != nil {
			e.t.Fatal(err)
		}
		rd = bytes.NewReader(js)
	}
	r := httptest.NewRequest(method, path, rd)
	r.RemoteAddr = "127.0.0.1:40000"
	r.Host = "127.0.0.1:8787"
	if body != nil {
		r.Header.Set("Content-Type", ct)
	}
	switch mode {
	case asSession:
		if e.cookie != nil {
			r.AddCookie(e.cookie)
		}
		r.Header.Set(auth.RequestHeader, "1")
	case asCLI:
		r.Header.Set("Authorization", "Bearer "+e.cliToken)
	case asExt:
		r.Header.Set("Authorization", "Bearer "+e.extToken)
		r.Header.Set("Origin", e.extOrigin)
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	e.h.ServeHTTP(rr, r)
	return rr
}

// multipartCSV builds a multipart body with the CSV in the field "file".
func multipartCSV(t *testing.T, csv string, format string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("file", "export.csv")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write([]byte(csv))
	if format != "" {
		_ = mw.WriteField("format", format)
	}
	_ = mw.Close()
	return buf.Bytes(), mw.FormDataContentType()
}

// errCode decodes the error code of a response.
func errCode(t *testing.T, rr *httptest.ResponseRecorder) string {
	t.Helper()
	code, _ := decodeErr(t, rr)
	return code
}

// decodeBody decodes a JSON object body.
func decodeBody(t *testing.T, rr *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &m); err != nil {
		t.Fatalf("body %q: %v", rr.Body.String(), err)
	}
	return m
}
