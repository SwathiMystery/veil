package model

import "encoding/json"

// This file holds the decrypted, API facing shapes of section 6. Services
// (wave 1) return them, handlers marshal them unchanged. Field names and json
// tags follow the route tables in docs/SPEC.md section 6 exactly. Timestamps
// are unix seconds and 0 means null.

// Match is the extension cross origin verdict on an identity list item.
type Match struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason"`
}

// AliasRef is the alias summary nested in an identity.
type AliasRef struct {
	ID            string `json:"id"`
	Address       string `json:"address"`
	Status        string `json:"status"`
	Policy        string `json:"policy"`
	Forward       bool   `json:"forward"`
	DomainBackend string `json:"domain_backend"`
}

// PhoneRef is the R2 phone summary nested in an identity; always nil in R1.
type PhoneRef struct {
	ID   string `json:"id"`
	E164 string `json:"e164"`
}

// IdentityItem is one row of GET /v1/identities.
type IdentityItem struct {
	ID          string    `json:"id"`
	Label       string    `json:"label"`
	Sites       []string  `json:"sites"`
	Favorite    bool      `json:"favorite"`
	IsDefault   bool      `json:"is_default"`
	HasPassword bool      `json:"has_password"`
	HasTOTP     bool      `json:"has_totp"`
	Username    string    `json:"username"`
	Alias       *AliasRef `json:"alias"`
	Phone       *PhoneRef `json:"phone"`
	CreatedAt   int64     `json:"created_at"`
	UpdatedAt   int64     `json:"updated_at"`
	DeletedAt   int64     `json:"deleted_at"`
	Match       Match     `json:"match"`
}

// TOTPInfo describes a stored TOTP secret without revealing a code.
type TOTPInfo struct {
	URI       string `json:"uri"`
	Issuer    string `json:"issuer"`
	Digits    int    `json:"digits"`
	Period    int    `json:"period"`
	Algorithm string `json:"algorithm"`
}

// TOTPCode is a live code with its remaining validity.
type TOTPCode struct {
	Code        string `json:"code"`
	SecondsLeft int    `json:"seconds_left"`
	Period      int    `json:"period,omitempty"`
	Digits      int    `json:"digits,omitempty"`
}

// TOTPSet is the body of PUT /v1/identities/{id}/totp: either OTPAuthURI or
// Secret with the optional parameters.
type TOTPSet struct {
	OTPAuthURI string `json:"otpauth_uri"`
	Secret     string `json:"secret"`
	Issuer     string `json:"issuer"`
	Digits     int    `json:"digits"`
	Period     int    `json:"period"`
	Algorithm  string `json:"algorithm"`
}

// FieldView is a decrypted custom field.
type FieldView struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Label     string `json:"label"`
	Value     string `json:"value"`
	Sensitive bool   `json:"sensitive"`
	Position  int    `json:"position"`
}

// FieldInput creates a custom field.
type FieldInput struct {
	Kind      string `json:"kind"`
	Label     string `json:"label"`
	Value     string `json:"value"`
	Sensitive bool   `json:"sensitive"`
}

// FieldPatch updates a custom field; nil means unchanged.
type FieldPatch struct {
	Label     *string `json:"label"`
	Value     *string `json:"value"`
	Sensitive *bool   `json:"sensitive"`
	Position  *int    `json:"position"`
}

// PasswordHistoryEntry is one replaced password.
type PasswordHistoryEntry struct {
	Password   string `json:"password"`
	ReplacedAt int64  `json:"replaced_at"`
}

// IdentityDetail is the full identity of GET /v1/identities/{id}.
type IdentityDetail struct {
	ID              string                 `json:"id"`
	Label           string                 `json:"label"`
	Sites           []string               `json:"sites"`
	Username        string                 `json:"username"`
	Password        string                 `json:"password"`
	TOTP            *TOTPInfo              `json:"totp"`
	Notes           string                 `json:"notes"`
	Favorite        bool                   `json:"favorite"`
	IsDefault       bool                   `json:"is_default"`
	Alias           *AliasRef              `json:"alias"`
	Phone           *PhoneRef              `json:"phone"`
	Fields          []FieldView            `json:"fields"`
	PasswordHistory []PasswordHistoryEntry `json:"password_history"`
	CreatedAt       int64                  `json:"created_at"`
	UpdatedAt       int64                  `json:"updated_at"`
	DeletedAt       int64                  `json:"deleted_at"`
}

// IdentityQuery is the filter of GET /v1/identities.
type IdentityQuery struct {
	Q        string
	Host     string
	TopHost  string
	Favorite *bool
	Deleted  bool
	Limit    int
	Cursor   string
}

// PassphraseOptions configures the passphrase generator.
type PassphraseOptions struct {
	Words      int    `json:"words"`
	Separator  string `json:"separator"`
	Capitalize bool   `json:"capitalize"`
	Number     bool   `json:"number"`
}

// PasswordOptions is the body of POST /v1/generate/password and the
// password_options of identity creation. A nil Passphrase means a character
// password.
type PasswordOptions struct {
	Length         int                `json:"length"`
	Upper          bool               `json:"upper"`
	Lower          bool               `json:"lower"`
	Digits         bool               `json:"digits"`
	Symbols        bool               `json:"symbols"`
	MinDigits      int                `json:"min_digits"`
	MinSymbols     int                `json:"min_symbols"`
	AvoidAmbiguous bool               `json:"avoid_ambiguous"`
	Passphrase     *PassphraseOptions `json:"passphrase"`
}

// IdentityCreate is the body of POST /v1/identities.
type IdentityCreate struct {
	Label           string           `json:"label"`
	Host            string           `json:"host"`
	Sites           []string         `json:"sites"`
	Want            []string         `json:"want"`
	DomainID        string           `json:"domain_id"`
	AliasFormat     string           `json:"alias_format"`
	DestinationID   string           `json:"destination_id"`
	PasswordOptions *PasswordOptions `json:"password_options"`
}

// IdentityPatch is the body of PATCH /v1/identities/{id}; nil means
// unchanged.
type IdentityPatch struct {
	Label     *string   `json:"label"`
	Sites     *[]string `json:"sites"`
	Username  *string   `json:"username"`
	Password  *string   `json:"password"`
	Notes     *string   `json:"notes"`
	Favorite  *bool     `json:"favorite"`
	IsDefault *bool     `json:"is_default"`
}

// GenerateRequest is the body of POST /v1/identities/{id}/generate.
type GenerateRequest struct {
	Field   string          `json:"field"`
	Options json.RawMessage `json:"options"`
}

// FillView is the payload of GET /v1/identities/{id}/fill.
type FillView struct {
	Username string    `json:"username"`
	Email    string    `json:"email"`
	Password string    `json:"password"`
	TOTP     *TOTPCode `json:"totp"`
}

// OTPCode is a verification code extracted from recent inbound mail.
type OTPCode struct {
	Code       string `json:"code"`
	ReceivedAt int64  `json:"received_at"`
	From       string `json:"from"`
	MessageID  string `json:"message_id"`
}

// AliasCounters are the per alias statistics.
type AliasCounters struct {
	Forwarded int64 `json:"forwarded"`
	Blocked   int64 `json:"blocked"`
	Held      int64 `json:"held"`
	Replied   int64 `json:"replied"`
	Sent      int64 `json:"sent"`
}

// AliasBackendState is the provisioning state of an alias.
type AliasBackendState struct {
	SyncedAt int64  `json:"synced_at"`
	Error    string `json:"error"`
	CFRuleID string `json:"cf_rule_id"`
}

// AliasView is one alias of GET /v1/aliases.
type AliasView struct {
	ID              string            `json:"id"`
	IdentityID      string            `json:"identity_id"`
	Address         string            `json:"address"`
	Format          string            `json:"format"`
	Status          string            `json:"status"`
	Policy          string            `json:"policy"`
	Forward         bool              `json:"forward"`
	KeepCopy        bool              `json:"keep_copy"`
	AllowExtensions bool              `json:"allow_extensions"`
	DestinationID   string            `json:"destination_id"`
	FromName        string            `json:"from_name"`
	Counters        AliasCounters     `json:"counters"`
	LastInboundAt   int64             `json:"last_inbound_at"`
	LastOutboundAt  int64             `json:"last_outbound_at"`
	Backend         AliasBackendState `json:"backend"`
	DeletedAt       int64             `json:"deleted_at"`
}

// AliasQuery filters GET /v1/aliases.
type AliasQuery struct {
	IdentityID string
	Status     string
	DomainID   string
}

// AliasCreate is the body of POST /v1/aliases.
type AliasCreate struct {
	IdentityID    string `json:"identity_id"`
	DomainID      string `json:"domain_id"`
	Format        string `json:"format"`
	LocalPart     string `json:"local_part"`
	Policy        string `json:"policy"`
	Forward       *bool  `json:"forward"`
	DestinationID string `json:"destination_id"`
}

// AliasPatch is the body of PATCH /v1/aliases/{id}; nil means unchanged.
type AliasPatch struct {
	Status          *string `json:"status"`
	Policy          *string `json:"policy"`
	Forward         *bool   `json:"forward"`
	KeepCopy        *bool   `json:"keep_copy"`
	AllowExtensions *bool   `json:"allow_extensions"`
	DestinationID   *string `json:"destination_id"`
	FromName        *string `json:"from_name"`
}

// ContactView is one contact of GET /v1/aliases/{id}/contacts. Name is empty
// while the vault is locked.
type ContactView struct {
	ID             string `json:"id"`
	Address        string `json:"address"`
	Name           string `json:"name"`
	ReverseAlias   string `json:"reverse_alias"`
	Status         string `json:"status"`
	NIn            int64  `json:"n_in"`
	NOut           int64  `json:"n_out"`
	FirstSeenAt    int64  `json:"first_seen_at"`
	LastInboundAt  int64  `json:"last_inbound_at"`
	LastOutboundAt int64  `json:"last_outbound_at"`
}

// ContactPatch is the body of PATCH /v1/contacts/{id}.
type ContactPatch struct {
	Status *string `json:"status"`
	Name   *string `json:"name"`
}

// RequestView is one row of GET /v1/requests. LatestSubject is empty while
// locked.
type RequestView struct {
	Contact   ContactView `json:"contact"`
	HeldCount int         `json:"held_count"`
	// AliasID and AliasAddress name the alias the sender wrote to;
	// IdentityLabel is its identity's label, empty while the vault is
	// locked (V class).
	AliasID       string `json:"alias_id"`
	AliasAddress  string `json:"alias_address"`
	IdentityLabel string `json:"identity_label"`
	LatestSubject string `json:"latest_subject"`
	LatestAt      int64  `json:"latest_at"`
}

// MessageContact is the contact summary inside a message.
type MessageContact struct {
	Address      string `json:"address"`
	Name         string `json:"name"`
	ReverseAlias string `json:"reverse_alias"`
}

// MessageSummary is one row of GET /v1/messages.
type MessageSummary struct {
	ID             string          `json:"id"`
	AliasID        string          `json:"alias_id"`
	IdentityLabel  string          `json:"identity_label"`
	AliasAddress   string          `json:"alias_address"`
	Contact        *MessageContact `json:"contact"`
	Channel        string          `json:"channel"`
	Direction      string          `json:"direction"`
	Status         string          `json:"status"`
	Subject        string          `json:"subject"`
	Snippet        string          `json:"snippet"`
	HasAttachments bool            `json:"has_attachments"`
	Read           bool            `json:"read"`
	AuthResults    string          `json:"auth_results"`
	ReceivedAt     int64           `json:"received_at"`
}

// MessageHeaders are the display headers of GET /v1/messages/{id}.
type MessageHeaders struct {
	From      string `json:"from"`
	To        string `json:"to"`
	Cc        string `json:"cc"`
	ReplyTo   string `json:"reply_to"`
	Date      string `json:"date"`
	MessageID string `json:"message_id"`
	InReplyTo string `json:"in_reply_to"`
}

// AttachmentInfo describes one attachment without its bytes.
type AttachmentInfo struct {
	N           int    `json:"n"`
	Name        string `json:"name"`
	ContentType string `json:"content_type"`
	Size        int    `json:"size"`
	CID         string `json:"cid"`
}

// OutboxState is the delivery state nested in an outbound message.
type OutboxState struct {
	Status    string `json:"status"`
	LastError string `json:"last_error"`
}

// MessageDetail is GET /v1/messages/{id}.
type MessageDetail struct {
	MessageSummary
	Headers      MessageHeaders   `json:"headers"`
	Text         string           `json:"text"`
	HasHTML      bool             `json:"has_html"`
	Attachments  []AttachmentInfo `json:"attachments"`
	ReverseAlias string           `json:"reverse_alias"`
	Outbox       *OutboxState     `json:"outbox"`
}

// MessagePart is one MIME part with its bytes, for the /view routes.
type MessagePart struct {
	N           int
	Name        string
	ContentType string
	CID         string
	Data        []byte
}

// MessageBody is what the sandboxed /view routes need: the HTML part and the
// inline and attached parts (those the PartRef asked for).
type MessageBody struct {
	HTML  []byte
	Parts []MessagePart
}

// PartRef selects what Mail.Body decodes. The zero value is everything:
// the HTML part plus every inline and attached part. HTMLOnly keeps just
// the HTML; N or CID keeps just that one part (and the HTML). Unselected
// bodies are measured, never copied into memory.
type PartRef struct {
	HTMLOnly bool
	N        int
	CID      string
}

// All reports whether the reference asks for every part.
func (r PartRef) All() bool { return !r.HTMLOnly && r.N == 0 && r.CID == "" }

// MessageQuery filters GET /v1/messages.
type MessageQuery struct {
	IdentityID string
	AliasID    string
	Channel    string
	Status     string
	Unread     bool
	Q          string
	Limit      int
	Cursor     string
}

// ComposeAttachment is an attachment supplied by the UI as base64.
type ComposeAttachment struct {
	Name        string `json:"name"`
	ContentType string `json:"content_type"`
	Base64      string `json:"base64"`
}

// ReplyRequest is the body of POST /v1/messages/{id}/reply.
type ReplyRequest struct {
	Text        string              `json:"text"`
	HTML        string              `json:"html"`
	Attachments []ComposeAttachment `json:"attachments"`
}

// SendRequest is the body of POST /v1/messages/send.
type SendRequest struct {
	AliasID     string              `json:"alias_id"`
	To          []string            `json:"to"`
	Cc          []string            `json:"cc"`
	Subject     string              `json:"subject"`
	Text        string              `json:"text"`
	HTML        string              `json:"html"`
	Attachments []ComposeAttachment `json:"attachments"`
}

// SendResult is the 201 body of reply and send.
type SendResult struct {
	MessageID string `json:"message_id"`
	OutboxID  string `json:"outbox_id"`
}

// OutboxView is one row of GET /v1/outbox.
type OutboxView struct {
	ID            string   `json:"id"`
	Kind          string   `json:"kind"`
	AliasAddress  string   `json:"alias_address"`
	EnvelopeTo    []string `json:"envelope_to"`
	Status        string   `json:"status"`
	Attempts      int      `json:"attempts"`
	NextAttemptAt int64    `json:"next_attempt_at"`
	LastError     string   `json:"last_error"`
	CreatedAt     int64    `json:"created_at"`
}

// Zone is one Cloudflare zone of GET /v1/cloudflare/zones.
type Zone struct {
	ZoneID              string `json:"zone_id"`
	Name                string `json:"name"`
	AccountID           string `json:"account_id"`
	EmailRoutingEnabled bool   `json:"email_routing_enabled"`
}

// Caps mirrors backend.Caps for the domain view (the two structs convert
// directly: model.Caps(b.Caps())).
type Caps struct {
	Inbox        bool `json:"inbox"`
	ReverseAlias bool `json:"reverse_alias"`
	Policy       bool `json:"policy"`
	CatchAll     bool `json:"catch_all"`
	MaxAliases   int  `json:"max_aliases"`
}

// DomainView is one row of GET /v1/domains.
type DomainView struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	ReplyDomain   string `json:"reply_domain"`
	Backend       string `json:"backend"`
	CatchAll      string `json:"catch_all"`
	CatchAllRegex string `json:"catch_all_regex"`
	Caps          Caps   `json:"caps"`
	DNSOK         bool   `json:"dns_ok"`
	DNSCheckedAt  int64  `json:"dns_checked_at"`
	CFRulesCount  int    `json:"cf_rules_count"`
	CFRulesLimit  int    `json:"cf_rules_limit"`
	DKIMSelector  string `json:"dkim_selector"`
	CreatedAt     int64  `json:"created_at"`
}

// DNSRecord is a name and value pair the user must publish.
type DNSRecord struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// DomainCreate is the body of POST /v1/domains.
type DomainCreate struct {
	Name        string `json:"name"`
	Backend     string `json:"backend"`
	CFZoneID    string `json:"cf_zone_id"`
	ReplyDomain string `json:"reply_domain"`
	CatchAll    string `json:"catch_all"`
}

// DomainCreated is the 201 body of POST /v1/domains.
type DomainCreated struct {
	Domain       DomainView `json:"domain"`
	WorkerSecret string     `json:"worker_secret,omitempty"`
	DKIMRecord   *DNSRecord `json:"dkim_record,omitempty"`
}

// DomainPatch is the body of PATCH /v1/domains/{id}; nil means unchanged.
type DomainPatch struct {
	CatchAll      *string `json:"catch_all"`
	CatchAllRegex *string `json:"catch_all_regex"`
	ReplyDomain   *string `json:"reply_domain"`
	Backend       *string `json:"backend"`
}

// WorkerBundle is GET /v1/domains/{id}/worker.
type WorkerBundle struct {
	Script       string `json:"script"`
	WranglerToml string `json:"wrangler_toml"`
	SecretSet    bool   `json:"secret_set"`
}

// DNSCheck is one row of the DNS checklist. It mirrors backend.Check with the
// json names of section 6.
type DNSCheck struct {
	Check    string `json:"check"`
	OK       bool   `json:"ok"`
	Expected string `json:"expected"`
	Found    string `json:"found"`
	Help     string `json:"help"`
}

// UnmanagedRule is a provider rule veil did not create.
type UnmanagedRule struct {
	RuleID  string   `json:"rule_id"`
	Matcher string   `json:"matcher"`
	Actions []string `json:"actions"`
}

// ReconcileReport is POST /v1/domains/{id}/reconcile.
type ReconcileReport struct {
	Managed   int             `json:"managed"`
	Unmanaged []UnmanagedRule `json:"unmanaged"`
	Missing   []string        `json:"missing"`
	Repaired  int             `json:"repaired"`
}

// DestinationView is one row of GET /v1/destinations.
type DestinationView struct {
	ID           string `json:"id"`
	Kind         string `json:"kind"`
	Address      string `json:"address"`
	VerifiedAt   int64  `json:"verified_at"`
	CFVerifiedAt int64  `json:"cf_verified_at"`
	// CFAddressID is Cloudflare's id of the destination address, non empty
	// once it is registered there (Cloudflare then mails its own link).
	CFAddressID string `json:"cf_address_id"`
	IsDefault   bool   `json:"is_default"`
	HardBounces int    `json:"hard_bounces"`
	UnhealthyAt int64  `json:"unhealthy_at"`
}

// SecretInfo is one row of GET /v1/secrets.
type SecretInfo struct {
	Key       string `json:"key"`
	Set       bool   `json:"set"`
	UpdatedAt int64  `json:"updated_at"`
}

// AuditEntry is one row of GET /v1/audit.
type AuditEntry struct {
	ID     int64  `json:"id"`
	At     int64  `json:"at"`
	Actor  string `json:"actor"`
	Event  string `json:"event"`
	Detail string `json:"detail"`
}

// DoctorCheck is one row of GET /v1/doctor.
type DoctorCheck struct {
	Check  string `json:"check"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}
