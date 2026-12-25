package httpapi

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
	"github.com/SwathiMystery/veil/internal/vault"
)

// Deps is everything a handler may reach. Step 0 defines the interfaces,
// wave 1 service steps implement them, handler steps call them. Signature
// changes go through the step 0 owner (docs/CONTRACTS.md).
type Deps struct {
	Store    *store.Store
	Vault    *vault.Vault
	Auth     Auth
	Identity Identity
	Alias    Alias
	Mail     Mail
	Backends Backends
	Jobs     Jobs
	Settings Settings
	Audit    Audit
	Logger   *slog.Logger
}

// Auth identifies callers (auth step, internal/auth). Guard in middleware.go
// uses it; handlers read the result with PrincipalFrom.
type Auth interface {
	// Authenticate returns the caller behind the session cookie or bearer
	// token, or an error from model (ErrUnauthed, ErrOrigin, ErrRateLimited).
	Authenticate(r *http.Request) (Principal, error)
}

// Identity is the identity service (vault and identity step, internal/identity).
type Identity interface {
	List(ctx context.Context, q model.IdentityQuery) (items []model.IdentityItem, nextCursor string, err error)
	Get(ctx context.Context, id string) (*model.IdentityDetail, error)
	Create(ctx context.Context, req model.IdentityCreate) (*model.IdentityDetail, error)
	Update(ctx context.Context, id string, patch model.IdentityPatch) (*model.IdentityDetail, error)
	// Delete soft deletes, or purges immediately when purge is set.
	Delete(ctx context.Context, id string, purge bool) error
	Restore(ctx context.Context, id string) (*model.IdentityDetail, error)
	// Generate regenerates one field ("email", "username", "password") and
	// returns the new plaintext value.
	Generate(ctx context.Context, id string, req model.GenerateRequest) (value string, err error)
	Fill(ctx context.Context, id string) (*model.FillView, error)
	TOTPCode(ctx context.Context, id string) (*model.TOTPCode, error)
	SetTOTP(ctx context.Context, id string, req model.TOTPSet) (*model.TOTPCode, error)
	ClearTOTP(ctx context.Context, id string) error
	History(ctx context.Context, id string) ([]model.PasswordHistoryEntry, error)
	Fields(ctx context.Context, id string) ([]model.FieldView, error)
	AddField(ctx context.Context, id string, in model.FieldInput) (*model.FieldView, error)
	UpdateField(ctx context.Context, fieldID string, patch model.FieldPatch) (*model.FieldView, error)
	DeleteField(ctx context.Context, fieldID string) error
	// Generators behind POST /v1/generate/password and /username.
	GeneratePassword(opts model.PasswordOptions) (string, error)
	GenerateUsername() (string, error)
}

// Alias is the alias, contact and request service (mail core step,
// internal/alias).
type Alias interface {
	List(ctx context.Context, q model.AliasQuery) ([]model.AliasView, error)
	Create(ctx context.Context, req model.AliasCreate) (*model.AliasView, error)
	Get(ctx context.Context, id string) (*model.AliasView, error)
	Update(ctx context.Context, id string, patch model.AliasPatch) (*model.AliasView, error)
	Delete(ctx context.Context, id string) error
	Restore(ctx context.Context, id string) (*model.AliasView, error)
	// Sync re-pushes the alias to its backend.
	Sync(ctx context.Context, id string) (*model.AliasView, error)
	// Preview generates a local part for POST /v1/generate/alias without
	// storing anything.
	Preview(ctx context.Context, domainID, format, site string) (localPart, address string, err error)
	Contacts(ctx context.Context, aliasID, status string) ([]model.ContactView, error)
	CreateContact(ctx context.Context, aliasID, address, name string) (*model.ContactView, error)
	UpdateContact(ctx context.Context, contactID string, patch model.ContactPatch) (*model.ContactView, error)
	DeleteContact(ctx context.Context, contactID string) error
	Requests(ctx context.Context) ([]model.RequestView, error)
	// Approve releases held messages into the outbox; Block discards them.
	Approve(ctx context.Context, contactID string) error
	Block(ctx context.Context, contactID string) error
}

// Mail is the inbox, compose and outbox service (mail core and egress
// steps).
type Mail interface {
	Messages(ctx context.Context, q model.MessageQuery) (items []model.MessageSummary, nextCursor string, err error)
	Message(ctx context.Context, id string) (*model.MessageDetail, error)
	// Body returns the HTML part and the inline and attached parts for the
	// sandboxed /view routes; want narrows the decode to the HTML alone or
	// to one part (the zero value is everything).
	Body(ctx context.Context, id string, want model.PartRef) (*model.MessageBody, error)
	Raw(ctx context.Context, id string) ([]byte, error)
	MarkRead(ctx context.Context, id string, read bool) error
	Delete(ctx context.Context, id string) error
	// Release forwards a held or stored only message now, optionally
	// approving its contact.
	Release(ctx context.Context, id string, approveContact bool) error
	Reply(ctx context.Context, id string, req model.ReplyRequest) (*model.SendResult, error)
	Send(ctx context.Context, req model.SendRequest) (*model.SendResult, error)
	// OTPCodes extracts 4 to 8 digit codes from the last 15 minutes of mail
	// to the identity's alias.
	OTPCodes(ctx context.Context, identityID string) ([]model.OTPCode, error)
	Outbox(ctx context.Context, status string) ([]model.OutboxView, error)
	RetryOutbox(ctx context.Context, id string) error
	DeleteOutbox(ctx context.Context, id string) error
	// TestEgress sends a test mail to a destination address.
	TestEgress(ctx context.Context, to string) (ok bool, detail string, err error)
}

// Backends is the domain and destination service (backends and DNS step).
type Backends interface {
	Zones(ctx context.Context) ([]model.Zone, error)
	Domains(ctx context.Context) ([]model.DomainView, error)
	CreateDomain(ctx context.Context, req model.DomainCreate) (*model.DomainCreated, error)
	Domain(ctx context.Context, id string) (*model.DomainView, error)
	UpdateDomain(ctx context.Context, id string, patch model.DomainPatch) (*model.DomainView, error)
	DeleteDomain(ctx context.Context, id string) error
	// DNS returns the checklist; live runs the lookups now (POST .../check),
	// otherwise the last stored result (GET .../dns).
	DNS(ctx context.Context, id string, live bool) ([]model.DNSCheck, error)
	Reconcile(ctx context.Context, id string) (*model.ReconcileReport, error)
	Worker(ctx context.Context, id string) (*model.WorkerBundle, error)
	// RotateWorkerSecret returns the new secret, shown once.
	RotateWorkerSecret(ctx context.Context, id string) (string, error)
	Destinations(ctx context.Context) ([]model.DestinationView, error)
	CreateDestination(ctx context.Context, kind, address string) (*model.DestinationView, error)
	VerifyDestination(ctx context.Context, id, code string) (*model.DestinationView, error)
	ResendDestination(ctx context.Context, id string) error
	SetDefaultDestination(ctx context.Context, id string) (*model.DestinationView, error)
	DeleteDestination(ctx context.Context, id string) error
}

// Jobs is the durable job queue (egress and jobs step, internal/jobs).
type Jobs interface {
	// Enqueue inserts a job row; payload is marshalled to JSON and must never
	// hold secrets. runAt is unix seconds, 0 means now.
	Enqueue(ctx context.Context, kind string, payload any, runAt int64) (id string, err error)
}

// Settings is the preference and secret store (vault and identity step,
// internal/store/settings_q.go).
type Settings interface {
	// All returns every setting key with defaults filled in.
	All(ctx context.Context) (map[string]string, error)
	Get(ctx context.Context, key string) (string, error)
	// Set applies a partial map and returns the full map.
	Set(ctx context.Context, values map[string]string) (map[string]string, error)
	Secrets(ctx context.Context) ([]model.SecretInfo, error)
	SetSecret(ctx context.Context, key, value string) error
	DeleteSecret(ctx context.Context, key string) error
}

// Audit writes and reads the audit log (auth step, internal/audit).
type Audit interface {
	// Log records an event. It never fails the request; implementations log
	// their own errors. Detail must not contain secrets; addresses are
	// hashed by the implementation.
	Log(ctx context.Context, actor, event, detail string)
	List(ctx context.Context, limit int, before int64) ([]model.AuditEntry, error)
}
