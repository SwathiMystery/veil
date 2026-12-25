package model

// String enumerations used by CHECK constraints in section 5. The alias
// package re-exports the alias and contact ones with typed constants.
const (
	BackendCloudflareRules  = "cloudflare_rules"
	BackendCloudflareWorker = "cloudflare_worker"
	BackendNativeSMTP       = "native_smtp"

	CatchAllReject     = "reject"
	CatchAllAutoCreate = "auto_create"

	DestinationEmail = "email"
	DestinationPhone = "phone"

	AliasFormatWords  = "words"
	AliasFormatSite   = "site"
	AliasFormatChars  = "chars"
	AliasFormatUUID   = "uuid"
	AliasFormatCustom = "custom"

	AliasActive   = "active"
	AliasDisabled = "disabled"
	AliasDeleted  = "deleted"

	PolicyUnrestricted = "unrestricted"
	PolicyApproval     = "approval"
	PolicyLocked       = "locked"

	ContactPending  = "pending"
	ContactApproved = "approved"
	ContactBlocked  = "blocked"

	ChannelEmail     = "email"
	ChannelSMS       = "sms"
	ChannelMMS       = "mms"
	ChannelCall      = "call"
	ChannelVoicemail = "voicemail"
	ChannelSystem    = "system"

	DirectionIn  = "in"
	DirectionOut = "out"

	MessageHeld      = "held"
	MessageStored    = "stored"
	MessageForwarded = "forwarded"
	MessageDiscarded = "discarded"
	MessageQueued    = "queued"
	MessageSent      = "sent"
	MessageFailed    = "failed"
	MessageBounced   = "bounced"

	SourceSMTP       = "smtp"
	SourceCloudflare = "cloudflare"
	SourceSubmission = "submission"
	SourceApp        = "app"
	SourceSystem     = "system"

	OutboxForward = "forward"
	OutboxReply   = "reply"
	OutboxSend    = "send"
	OutboxVerify  = "verify"
	OutboxSystem  = "system"

	OutboxQueued  = "queued"
	OutboxSending = "sending"
	OutboxSent    = "sent"
	OutboxFailed  = "failed"
	OutboxBounced = "bounced"

	ScopeExt  = "ext"
	ScopeCLI  = "cli"
	ScopeSMTP = "smtp"

	FieldText    = "text"
	FieldNote    = "note"
	FieldAddress = "address"
	FieldDate    = "date"
	FieldURL     = "url"

	JobCFSyncAlias  = "cf_sync_alias"
	JobCFVerifyPoll = "cf_verify_poll"
	JobCFReconcile  = "cf_reconcile"
	JobPurge        = "purge"
	JobDNSCheck     = "dns_check"
	JobHeldExpire   = "held_expire"
)

// Setting keys (section 5, setting table comment).
const (
	SettingIdleLockSeconds           = "idle_lock_seconds"
	SettingDefaultDomainID           = "default_domain_id"
	SettingDefaultDestinationID      = "default_destination_id"
	SettingDefaultPolicy             = "default_policy"
	SettingDefaultForward            = "default_forward"
	SettingDefaultAliasFormat        = "default_alias_format"
	SettingDefaultKeepCopy           = "default_keep_copy"
	SettingPasswordLength            = "password_length"
	SettingPasswordSymbols           = "password_symbols"
	SettingDisplayNameMode           = "display_name_mode"
	SettingBannerEnabled             = "banner_enabled"
	SettingReverseAliasIncludeSender = "reverse_alias_include_sender"
	SettingEgressMode                = "egress_mode"
	SettingRelayHost                 = "relay_host"
	SettingRelayPort                 = "relay_port"
	SettingRelayUsername             = "relay_username"
	SettingRelayTLS                  = "relay_tls"
	SettingRelaySigns                = "relay_signs"
	SettingCFAccountID               = "cf_account_id"
	SettingCFAuthservID              = "cf_authserv_id"
)

// Secret keys (section 5, secret table comment and PUT /v1/secrets/{key}).
const (
	SecretCFAPIToken      = "cf_api_token"
	SecretRelayPassword   = "relay_password"
	SecretTwilioAuthToken = "twilio_auth_token"
	SecretTelnyxAPIKey    = "telnyx_api_key"
	SecretSMSPIN          = "sms_pin"
)

// Meta keys.
const (
	MetaInstanceID = "instance_id"
	MetaCreatedAt  = "created_at"
	MetaPublicHost = "public_host"
)
