// Package model holds plain structs for every table in docs/SPEC.md section 5
// plus the decrypted, API facing views that the httpapi Deps interfaces
// exchange. It has no dependencies and no behaviour.
//
// Conventions:
//   - Ids are 26 character strings from package ids.
//   - Timestamps are unix seconds (int64). A nullable INTEGER column is 0 when
//     SQL NULL; 0 is never a real timestamp in this system.
//   - Nullable TEXT is "" when NULL, nullable BLOB is nil when NULL.
//   - Columns ending in _enc hold V or M class blobs, _senc hold S class blobs
//     (section 4.2). The struct field keeps the suffix so a reader can see at a
//     glance which values need the vault.
//   - INTEGER 0/1 flags are bool.
package model

// Meta is one row of the meta table (instance_id, created_at, public_host).
type Meta struct {
	Key   string
	Value string
}

// Vault is the single row (id = 1) that holds the wrapped vault key.
type Vault struct {
	ID                int64
	KDF               string
	KDFMemKiB         int64
	KDFTime           int64
	KDFPar            int64
	KDFSalt           []byte
	VKWrapped         []byte
	VKWrappedRecovery []byte
	VKWrappedDevice   []byte
	MailboxPub        []byte
	MailboxPrivEnc    []byte
	CreatedAt         int64
	PasswordChangedAt int64
	RecoveryRotatedAt int64
}

// Setting is a non secret preference (plaintext).
type Setting struct {
	Key   string
	Value string
}

// Secret is an operational secret stored S class.
type Secret struct {
	Key       string
	ValueSenc []byte
	UpdatedAt int64
}

// Session is a web UI login.
type Session struct {
	ID         string
	TokenHash  []byte
	CreatedAt  int64
	LastSeenAt int64
	ExpiresAt  int64
	IP         string
	UserAgent  string
}

// APIToken is a bearer token for the extension (ext), the CLI (cli) or SMTP
// submission (smtp).
type APIToken struct {
	ID         string
	Name       string
	Prefix     string
	TokenHash  []byte
	Scope      string
	Origin     string
	CreatedAt  int64
	LastUsedAt int64
	ExpiresAt  int64
	RevokedAt  int64
}

// PairingCode is a one time 9 digit extension pairing code.
type PairingCode struct {
	ID        string
	CodeHMAC  []byte
	NameHint  string
	CreatedAt int64
	ExpiresAt int64
	Attempts  int64
	UsedAt    int64
}

// Identity is the top level object: one per site or purpose.
type Identity struct {
	ID                 string
	LabelEnc           []byte
	SitesEnc           []byte
	UsernameEnc        []byte
	PasswordEnc        []byte
	PasswordHistoryEnc []byte
	TOTPEnc            []byte
	NotesEnc           []byte
	Favorite           bool
	IsDefault          bool
	CreatedAt          int64
	UpdatedAt          int64
	DeletedAt          int64
	PurgeAfter         int64
}

// CustomField is a typed extra value on an identity.
type CustomField struct {
	ID         string
	IdentityID string
	Position   int64
	Kind       string
	LabelEnc   []byte
	ValueEnc   []byte
	Sensitive  bool
	CreatedAt  int64
	UpdatedAt  int64
}

// Domain is an email domain the user controls, with its backend.
type Domain struct {
	ID               string
	Name             string
	ReplyDomain      string
	Backend          string
	CatchAll         string
	CatchAllRegex    string
	CFZoneID         string
	WorkerSecretSenc []byte
	DKIMSelector     string
	DKIMPrivSenc     []byte
	DKIMPubTXT       string
	DNSOK            bool
	DNSCheckedAt     int64
	CFRulesCount     int64
	CreatedAt        int64
	ReconciledAt     int64
}

// Destination is a verified forwarding target (email in R1, phone in R2).
type Destination struct {
	ID              string
	Kind            string
	Address         string
	VerifiedAt      int64
	VerifyCodeHMAC  []byte
	VerifyExpiresAt int64
	VerifyAttempts  int64
	CFAddressID     string
	CFVerifiedAt    int64
	CFPollUntil     int64
	IsDefault       bool
	HardBounces     int64
	UnhealthyAt     int64
	CreatedAt       int64
}

// Alias is the masked email address of an identity.
type Alias struct {
	ID              string
	IdentityID      string
	DomainID        string
	LocalPart       string
	Address         string
	Format          string
	Status          string
	Policy          string
	Forward         bool
	KeepCopy        bool
	AllowExtensions bool
	DestinationID   string
	FromNameSenc    []byte
	CFRuleID        string
	BackendSyncedAt int64
	BackendError    string
	NForwarded      int64
	NBlocked        int64
	NHeld           int64
	NReplied        int64
	NSent           int64
	LastInboundAt   int64
	LastOutboundAt  int64
	CreatedAt       int64
	UpdatedAt       int64
	DeletedAt       int64
	PurgeAfter      int64
}

// BurnedAddress is an alias address that may never be reissued.
type BurnedAddress struct {
	Address  string
	BurnedAt int64
}

// Contact is an external correspondent of one alias, with its reverse alias
// token.
type Contact struct {
	ID             string
	AliasID        string
	Address        string
	NameEnc        []byte
	ReverseToken   string
	Status         string
	NIn            int64
	NOut           int64
	FirstSeenAt    int64
	LastInboundAt  int64
	LastOutboundAt int64
}

// Message is one inbound or outbound item of the inbox.
type Message struct {
	ID             string
	AliasID        string
	ContactID      string
	PhoneNumberID  string
	Channel        string
	Direction      string
	Status         string
	SubjectEnc     []byte
	SnippetEnc     []byte
	MessageIDHdr   string
	InReplyTo      string
	Size           int64
	HasAttachments bool
	Read           bool
	AuthResults    string
	Source         string
	ProviderID     string
	ReceivedAt     int64
	ForwardedAt    int64
	HeldUntil      int64
	Error          string
}

// MessageBlob is the full raw bytes of a message, M class.
type MessageBlob struct {
	MessageID string
	RawEnc    []byte
}

// Outbox is a queued outbound message; its id is also the VERP token.
type Outbox struct {
	ID            string
	MessageID     string
	AliasID       string
	DestinationID string
	Kind          string
	EnvelopeFrom  string
	EnvelopeTo    string // JSON array of addresses
	RawSenc       []byte
	Attempts      int64
	NextAttemptAt int64
	LastError     string
	Status        string
	CreatedAt     int64
	DoneAt        int64
}

// Job is a durable retry queue row for provider calls and housekeeping.
type Job struct {
	ID        string
	Kind      string
	Payload   string // JSON, never secrets
	RunAt     int64
	Attempts  int64
	LastError string
	DoneAt    int64
}

// IngressDedupe remembers sha256(raw) of accepted worker posts for 24 hours.
type IngressDedupe struct {
	Hash   []byte
	SeenAt int64
}

// RateCounter is a persistent sliding window bucket.
type RateCounter struct {
	Key         string
	WindowStart int64
	Count       int64
}

// ImportUpload is a staged CSV between preview and commit, V class.
type ImportUpload struct {
	ID        string
	DataEnc   []byte
	CreatedAt int64
}

// AuditLog is one audit event. Detail never contains secrets.
type AuditLog struct {
	ID     int64
	At     int64
	Actor  string
	Event  string
	Detail string
}

// PhoneNumber is an R2 table (0002_phone.sql); the struct exists so the R1
// message table can reference it without a cycle later.
type PhoneNumber struct {
	ID              string
	IdentityID      string
	Provider        string
	E164            string
	ProviderSID     string
	Caps            string // JSON {"voice":1,"sms":1,"mms":1}
	Status          string
	Locked          bool
	ForwardCalls    bool
	ForwardSMS      bool
	DestinationID   string
	SpokenLabelSenc []byte
	LastContactID   string
	LastActivityAt  int64
	CreatedAt       int64
	DeletedAt       int64
	ReleasedAt      int64
}

// PhoneContact is an R2 table (0002_phone.sql).
type PhoneContact struct {
	ID            string
	PhoneNumberID string
	E164          string
	NameEnc       []byte
	Status        string
	RoutingE164   string
	NIn           int64
	NOut          int64
	FirstSeenAt   int64
	LastSeenAt    int64
}
