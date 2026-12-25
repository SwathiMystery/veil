# Contracts (step 0)

Every exported type and signature below exists in the repo today. The column
"body owner" says which wave 1 step fills in or replaces the behaviour. Owners
keep the signatures; anything that needs to change in a step 0 file goes
through the step 0 owner.

Repo level: `go.mod` (go 1.26.0 after tidy; the eight direct deps of
SCOPE_R1.md are direct, google/uuid remains only as a transitive of
modernc.org/sqlite; every direct dep is imported by real code, so the former
`internal/deps/deps.go` pin package is gone), `Makefile` (build, test, vet,
size, tidy-check, punct-check, govulncheck, smoke), `.github/workflows/ci.yml`
(vet, test -race, govulncheck, tidy, punctuation, size and the smoke run that
enforces the idle RSS gate), `NOTICE`, `README.md`.

## cmd/veil and internal/cli

| Symbol | Body owner |
|---|---|
| `cmd/veil/main.go`: answers a bare `version`, `--version`, `-version` and installs the app composition root (`app.Install`); everything else calls `cli.Run(args)` | step 0 (done) |
| `internal/cli/cli.go`: `var Run = func(args []string) int`; help, usage, `version` behind global flags (`veil --json version`) and every subcommand are cli.Run's; `func Command(args []string) string` returns the command word after the global flags | CLI step |

## internal/version

`var Version = "dev"`, `var Commit = ""`, `func String() string`. Set with
`-X github.com/SwathiMystery/veil/internal/version.Version=...`.

## internal/ids

`const Length = 26`, `func New() string` (26 lowercase base32 of 16 random
bytes), `func Encode(b [16]byte) string`, `func Valid(s string) bool`,
`func UUIDv4() string`, `func FormatUUID(b [16]byte) string`. Done.

## internal/config

`type Config struct{ ConfigPath, Listen, PublicURL, DataDir, TLSCert, TLSKey,
ACMEHost string; Insecure, TrustProxy bool; SMTPListen, SMTPHostname,
SubmissionListen, LogLevel string; UnlockFrom []string; ServiceKey,
ServiceKeyFile, SetupToken string }`

`func Defaults() Config`, `func Load(args []string, getenv func(string) string) (Config, error)`
(flags > VEIL_* env > flat file > defaults, validated), `func FlagSet(name string, c *Config) *flag.FlagSet`,
`func ParseFlat(r io.Reader) (map[string]string, error)`, `func (c Config) Validate() error`,
`HasTLS() bool`, `IsLoopback() bool`, `UnlockNets() []*net.IPNet`, `SecureCookies() bool`,
`func IsLoopbackHost(host string) bool`, `var ErrInvalid`. Done, with tests.

File and env keys: listen, public_url, data, tls_cert, tls_key, acme_host,
insecure, trust_proxy, smtp_listen, smtp_hostname, submission_listen,
log_level, unlock_from (comma separated), service_key_file, setup_token.
Env is `VEIL_` + upper(key). service_key is environment only
(`VEIL_SERVICE_KEY`, base64); a config file containing it is rejected with
`ErrInvalid` so the key never sits next to the database path in a file that
gets backed up. `func (c Config) Warnings() []string` lists configurations
that work but are unsafe (insecure without trust_proxy); serve logs them
and the doctor reports them.

## internal/model

Table structs for every table of section 5 (`model.go`), string enumerations
and setting/secret/meta keys (`enums.go`), the API facing views with the json
tags of section 6 (`views.go`), and the shared error type (`errors.go`):

`type Error struct{ Status int; Code, Message string; Fields map[string]string; RetryAfter int }`
with `Is` matching by Code, sentinels `ErrBadRequest, ErrUnauthed, ErrForbidden,
ErrCSRF, ErrScope, ErrOrigin, ErrNotFound, ErrConflict, ErrInvalid,
ErrVaultLocked, ErrRateLimited, ErrBusy, ErrNotImplemented, ErrInternal`, and
constructors `Errorf, Conflict(code, msg), Invalid(fields), NotFound(what),
BadRequest(msg)`. Services return these; `httpapi.WriteError` renders them.

Conventions: timestamps are unix seconds, 0 means SQL NULL; nullable TEXT is
"", nullable BLOB is nil; 0/1 flags are bool. Done.

## internal/store

`type Store struct{ DB *sql.DB; Path string }`, `func Open(ctx, path) (*Store, error)`
(0600 file, pragmas WAL, foreign_keys, secure_delete, busy_timeout 5000,
synchronous NORMAL, `_txlock=immediate`, runs migrations), `func OpenDir(ctx, dir)`,
`func DSN(path string) string`, `(*Store) Close() error`, `Optimize(ctx) error`,
`Backup(ctx, dest string) error` (VACUUM INTO), `Migrate(ctx) (int, error)`,
`Version(ctx) (int, error)`, `func Migrations() ([]Migration, error)`.

`tx.go`: `type Querier interface{ ExecContext; QueryContext; QueryRowContext }`,
`(*Store) Tx(ctx, func(*sql.Tx) error) error` (BEGIN IMMEDIATE),
`(*Store) ReadTx(ctx, func(*sql.Tx) error) error` (deferred, read only),
`Now() int64`, `NullString, NullInt, NullBytes, Bool, Str, Int`,
`IsConstraint(err) bool`, `IsUnique(err) bool`, `IsNoRows(err) bool`.

`migrations/0001_init.sql` is the exact DDL of section 5. Per area query
files (`identity_q.go`, `alias_q.go`, `contact_q.go`, `message_q.go`,
`outbox_q.go`, `domain_q.go`, `destination_q.go`, `auth_q.go`,
`settings_q.go`, `job_q.go`, `audit_q.go`) are owned by the feature steps
named in section 13 and are not here yet. Done, with a smoke test.

## internal/crypto

```go
type Class byte; const ClassV = 0x01, ClassM = 0x02, ClassS = 0x03
type Params struct{ MemKiB, Time, Par uint32 }; var DefaultParams; func (Params) Validate() error
func DeriveKEK(password, salt []byte, p Params) []byte
func HKDF(ikm, salt []byte, info string, n int) []byte
func RecordKey(vk []byte) []byte            // HKDF(VK, nil, "veil/records/v1")
func RecoveryKEK(rk []byte) []byte          // HKDF(RK, nil, "veil/recovery/v1")
func AAD(table, id, col string) string      // "veil:" + table + ":" + id + ":" + col + ":v1"
func NewKey() ([]byte, error); func NewSalt() ([]byte, error)
func Wrap(key, pt []byte, aad string) ([]byte, error)              // ClassV
func WrapClass(class Class, key, pt []byte, aad string) ([]byte, error)
func Unwrap(key, blob []byte, aad string) ([]byte, error)          // V or S
func UnwrapClass(class Class, key, blob []byte, aad string) ([]byte, error)
func ClassOf(blob []byte) (Class, error)
func GenerateMailboxKey() (pub, priv []byte, err error)
func Seal(pub, pt []byte, aad string) ([]byte, error)              // ClassM
func Open(priv, blob []byte, aad string) ([]byte, error)
func Zero(b []byte)
func NewRecoveryKey() ([]byte, error); EncodeRecoveryKey(rk) string; FormatRecoveryKey(rk) string; DecodeRecoveryKey(s) ([]byte, error)
var ErrTamper, ErrFormat, ErrClass, ErrKeySize, ErrParams, ErrRecoveryKey
```

Decisions: the AEAD additional data is the class byte followed by the AAD
string, so blobs cannot be relabelled between classes. `NewRecoveryKey`
resamples until the base64url form has no "-", so the hyphenated 8-8-8-8-8-3
display decodes unambiguously (`_` stays). `DeriveKEK` treats zero params as
defaults; the floor is enforced by `Params.Validate` at write time. Done,
with the section 15 tests (libsodium KAT, RFC 5869 vectors).

## internal/vault (bodies: vault step)

```go
var ErrLocked, ErrNotImplemented, ErrBusy, ErrNotInitialized, ErrInitialized, ErrBadPassword, ErrNoDeviceKey, ErrTamper
type Status struct{ Initialized, Locked bool; UnlockedSince, LockAt int64; DeviceKey bool }
type Options struct{ Store *store.Store; DataDir string; ServiceKey []byte; IdleLock time.Duration; Logger *slog.Logger; OnLock func() }
func New(opts Options) (*Vault, error)
func (v *Vault) Initialized(ctx) (bool, error)                 // implemented
func (v *Vault) MailboxPub(ctx) ([]byte, error)                // implemented
func (v *Vault) Init(ctx, password []byte, p crypto.Params) (recoveryKey string, err error)   // stub
func (v *Vault) Unlock(ctx, password []byte) error            // stub
func (v *Vault) UnlockWithDevice(ctx) error                   // stub
func (v *Vault) Lock()                                         // implemented (zeroes keys, drops index)
func (v *Vault) Locked() bool                                  // implemented
func (v *Vault) Touch()                                        // implemented
func (v *Vault) Status(ctx) Status                             // implemented from state
func (v *Vault) Enc(table, id, col string, pt []byte) ([]byte, error)    // stub: V unlocked, M locked
func (v *Vault) Dec(table, id, col string, blob []byte) ([]byte, error)  // stub: ErrLocked when needed
func (v *Vault) EncS(table, id, col string, pt []byte) ([]byte, error)   // implemented
func (v *Vault) DecS(table, id, col string, blob []byte) ([]byte, error) // implemented
func (v *Vault) HMAC(data []byte) []byte                       // implemented, HMAC-SHA256(SK, data)
func (v *Vault) SiteLookup(etld1 string) []string              // implemented
func (v *Vault) SiteSet(identityID string, sites []string)     // implemented
func (v *Vault) ChangePassword(ctx, current, next []byte, p *crypto.Params) error   // stub
func (v *Vault) RotateRecoveryKey(ctx, password []byte) (string, error)             // stub
func (v *Vault) Recover(ctx, recoveryKey string, newPassword []byte) (string, error) // stub
func (v *Vault) SetDeviceKey(ctx, password []byte, enable bool) error               // stub
func (v *Vault) VerifyPassword(ctx, password []byte) error                          // stub
```

Stubs return `ErrNotImplemented`, which `httpapi.WriteError` maps to 501.

## internal/httpapi

| File | Owner |
|---|---|
| `server.go`: `type Middleware`, `type Area`, `type AreaFunc`, `func Register(a Area)`, `func New(cfg config.Config, d Deps) http.Handler`, `func Handle(mux, d, pattern string, a Access, h http.HandlerFunc)`, `func Recover(log) Middleware`, `func RequestLog(log) Middleware`. Owns `GET /v1/health` and the JSON fallback for unmatched `/v1/` requests (404 `not_found`, or 405 `method_not_allowed` with `Allow` when the path exists for other methods); claims nothing under `/`. | step 0, do not edit |
| `deps.go`: `type Deps struct{ Store *store.Store; Vault *vault.Vault; Auth; Identity; Alias; Mail; Backends; Jobs; Settings; Audit; Logger *slog.Logger }` and the interfaces below | step 0; changes by request |
| `context.go`: `type Access uint8` with `P, S, E, C, U` (and `AccessPublic, AccessSession, AccessExt, AccessCLI, AccessUnlocked`), `type Principal struct{ Kind, ID, Prefix, Scope, Origin string }`, `KindSession`, `KindToken`, `(Principal) Actor() string`, `(Principal) Satisfies(Access) bool`, `WithPrincipal(ctx, p)`, `PrincipalFrom(ctx) (Principal, bool)`, `ActorFrom(ctx) string` | step 0 |
| `errors.go`: `type Error = model.Error`, `func Classify(err) *model.Error`, `func WriteError(w, err)`, `func NotImplemented(w, r)` | step 0 |
| `json.go`: `WriteJSON(w, status, v)`, `NoContent(w)`, `ReadJSON(w, r, dst) error`, `ReadJSONMax(w, r, dst, max)`, `type ListEnvelope`, `WriteList(w, items, next)`, `WriteArray(w, items)`, `EmptyIfNil(items) any`, `Limit(r) int`, `Cursor(r) string`, `QueryBool(r, name, def) bool` | step 0 |
| `middleware_stub.go`: `func Chain(cfg config.Config, d Deps) []Middleware`, `func Guard(d Deps, a Access) Middleware`, `func SecurityHeaders(cfg) Middleware` | auth step deletes this file and defines the same three in `middleware.go` |

Handler files (steps 2, 7, 8, 9) register from `init()`:

```go
func init() { httpapi.Register(httpapi.AreaFunc(func(mux *http.ServeMux, d httpapi.Deps) {
    httpapi.Handle(mux, d, "GET /v1/identities", httpapi.S|httpapi.E|httpapi.C|httpapi.U, h.list)
}))}
```

Deps interfaces (implementer in brackets):

- `Auth` [auth step]: `Authenticate(r *http.Request) (Principal, error)`.
- `Identity` [vault and identity step]: `List(ctx, model.IdentityQuery) ([]model.IdentityItem, string, error)`, `Get`, `Create(ctx, model.IdentityCreate)`, `Update(ctx, id, model.IdentityPatch)`, `Delete(ctx, id, purge bool)`, `Restore`, `Generate(ctx, id, model.GenerateRequest) (string, error)`, `Fill`, `TOTPCode`, `SetTOTP(ctx, id, model.TOTPSet)`, `ClearTOTP`, `History`, `Fields`, `AddField(ctx, id, model.FieldInput)`, `UpdateField(ctx, fieldID, model.FieldPatch)`, `DeleteField`, `GeneratePassword(model.PasswordOptions) (string, error)`, `GenerateUsername() (string, error)`.
- `Alias` [mail core step]: `List(ctx, model.AliasQuery)`, `Create(ctx, model.AliasCreate)`, `Get`, `Update(ctx, id, model.AliasPatch)`, `Delete`, `Restore`, `Sync`, `Preview(ctx, domainID, format, site) (localPart, address string, err error)`, `Contacts(ctx, aliasID, status)`, `CreateContact(ctx, aliasID, address, name)`, `UpdateContact(ctx, contactID, model.ContactPatch)`, `DeleteContact`, `Requests(ctx)`, `Approve(ctx, contactID)`, `Block(ctx, contactID)`.
- `Mail` [mail core and egress steps]: `Messages(ctx, model.MessageQuery) ([]model.MessageSummary, string, error)`, `Message`, `Body(ctx, id, want model.PartRef) (*model.MessageBody, error)` (zero want decodes every part, `HTMLOnly` just the HTML, `N` or `CID` one part; unselected bodies are measured, not copied), `Raw`, `MarkRead(ctx, id, read)`, `Delete`, `Release(ctx, id, approveContact)`, `Reply(ctx, id, model.ReplyRequest) (*model.SendResult, error)`, `Send(ctx, model.SendRequest)`, `OTPCodes(ctx, identityID)`, `Outbox(ctx, status)`, `RetryOutbox`, `DeleteOutbox`, `TestEgress(ctx, to) (bool, string, error)`.
- `Backends` [backends and DNS step]: `Zones`, `Domains`, `CreateDomain(ctx, model.DomainCreate) (*model.DomainCreated, error)`, `Domain`, `UpdateDomain(ctx, id, model.DomainPatch)`, `DeleteDomain`, `DNS(ctx, id, live bool) ([]model.DNSCheck, error)`, `Reconcile(ctx, id) (*model.ReconcileReport, error)`, `Worker`, `RotateWorkerSecret(ctx, id) (string, error)`, `Destinations`, `CreateDestination(ctx, kind, address)`, `VerifyDestination(ctx, id, code)`, `ResendDestination`, `SetDefaultDestination`, `DeleteDestination`.
- `Jobs` [egress and jobs step]: `Enqueue(ctx, kind string, payload any, runAt int64) (string, error)`.
- `Settings` [vault and identity step, settings_q.go]: `All(ctx) (map[string]string, error)`, `Get(ctx, key)`, `Set(ctx, map[string]string) (map[string]string, error)`, `Secrets(ctx) ([]model.SecretInfo, error)`, `SetSecret(ctx, key, value)`, `DeleteSecret(ctx, key)`.
- `Audit` [auth step]: `Log(ctx, actor, event, detail string)`, `List(ctx, limit int, before int64) ([]model.AuditEntry, error)`.

Services return `*model.Error` (or wrap the sentinels) for 404, 409 with a
specific code, 422 with fields; `WriteError` also maps `vault.ErrLocked`
(423), `vault.ErrBusy` (503), `vault.ErrNotImplemented` (501) and
`sql.ErrNoRows` (404).

## internal/mail (interface only; bodies: mail core step)

`const MaxMessageBytes, MaxRecipients, MaxHeaderLines, MaxReceived, HeldFor`;
`type Inbound struct{ Source, RemoteIP, EnvelopeFrom, EnvelopeTo string; Raw []byte; ReceivedAt time.Time }`;
`type Decision int` with `Accept, Reject550, TempFail451`;
`type TargetKind int` with `TargetUnknown, TargetBounce, TargetReverseAlias, TargetAlias, TargetInitiate`;
`type Target struct{ Kind; Address, LocalPart string; Domain *model.Domain; Extension, Token, OutboxID, InitiateTo string; Alias *model.Alias; Contact *model.Contact; Destination *model.Destination; AutoCreated bool }`;
`type Pipeline interface{ ResolveRecipient(ctx, address) (Target, Decision, string); Handle(ctx, Inbound) (Decision, string, error) }`.

## internal/mail/egress (interface only; bodies: egress step)

`type Envelope struct{ From string; To []string }`;
`type Sender interface{ Send(ctx, env Envelope, raw []byte) (permanent bool, err error) }`;
`const ModeNone, ModeRelay, ModeDirect, RelayStartTLS, RelayImplicit`;
`type Item struct{ Kind, MessageID, AliasID, DestinationID string; Envelope; Raw []byte; Sign bool }`;
`type Queue interface{ Enqueue(ctx, Item) (outboxID string, err error) }`;
`var Backoff []time.Duration` (1m, 5m, 15m, 1h, 4h, 12h, 24h);
`func NextAttempt(attempts int, now time.Time) (time.Time, bool)`.

## internal/jobs

`var Backoff = []time.Duration{1m, 5m, 15m, 1h, 6h}` is the provider job
retry ladder, deliberately shorter than the outbox schedule above, and
`var DefaultMaxAttempts = 1 + len(Backoff)` (was a const 8 tied to
egress.Backoff). No Go caller outside internal/jobs references
DefaultMaxAttempts. `RetryIn(d, err)` overrides the ladder for one attempt
(a 429 Retry-After, a destination Cloudflare has not verified yet) and
`Permanent(err)` abandons the job.

## internal/backend (interface only; bodies: backends step)

Section 7.1 verbatim: `type Caps`, `type Check` (json: check, expected,
found, help, ok), `type UnmanagedRule`, `type Report`, `type Backend
interface`. Plus `const CloudflareRules, CloudflareWorker, NativeSMTP,
CloudflareRulesLimit = 200`, `var ErrUnknownBackend`, `type Registry` with
`NewRegistry()`, `Register(name, Backend)`, `Get(name) (Backend, error)`,
`For(dom *model.Domain) (Backend, error)`, `Names() []string`.
`model.Caps(b.Caps())` converts to the API view.

## internal/phone (interface only; R2)

Section 8.1 verbatim: `type Number`, `type HookURLs struct{ SMS, Voice, Status string }`, `type Provider interface`.

## internal/alias (bodies: mail core step; small functions are implemented)

`type Status string` (`StatusActive, StatusDisabled, StatusDeleted`),
`type Policy string` (`Unrestricted, Approval, Locked`),
`type ContactStatus string` (`ContactPending, ContactApproved, ContactBlocked`),
`type Outcome int` (`Deliver, Hold, DiscardBlocked, DiscardDeleted`),
`func Evaluate(policy Policy, aliasStatus Status, contact ContactStatus, identityDeleted bool) Outcome`
(section 7.6 step 4, implemented), `var Reserved []string`, `func IsReserved(local) bool`,
`const ReversePrefix = "ra+"`, `BouncePrefix = "b+"`, `ReverseTokenLen = 20`,
`func NewReverseToken() (string, error)`, `func ValidReverseToken(s) bool`,
`func ReverseAlias(token, replyDomain) string`,
`func ReverseAliasWithSender(token, senderAddress, replyDomain) string`,
`func VERPAddress(outboxID, domain) string`,
`type LocalKind int` (`LocalAlias, LocalBounce, LocalReverse, LocalInvalid`),
`type Parsed struct{ Kind; Base, Extension, Token, OutboxID, InitiateTo string }`,
`func ParseLocalPart(local string) Parsed`, `func SplitAddress(address) (local, domain string, ok bool)`.
Local part generation, validation and the status transition table are the
mail core step's to add in other files of this package.

## Still owned by nobody until wave 1

`internal/auth`, `internal/ratelimit`, `internal/audit`, `internal/identity`,
`internal/gen`, `internal/totp`, `internal/dns`, `internal/importer`,
`internal/jobs`, `internal/web`, `internal/backend/cloudflare`,
`internal/backend/native`, `internal/mail/auth`, `internal/mail/dkim`,
`internal/mail/ingress/*`, `ui/`, `extension/`, `deploy/`, `testdata/`.
