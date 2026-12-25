package identity

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SwathiMystery/veil/internal/gen"
	"github.com/SwathiMystery/veil/internal/ids"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
	"github.com/SwathiMystery/veil/internal/vault"
)

// Settings implements httpapi.Settings: the setting table with the defaults
// of section 5 filled in and validated on write, and the S class secret
// table. It lives here because the vault and identity step owns
// settings_q.go and the service needs the vault for S class encryption.
type Settings struct {
	st  *store.Store
	v   *vault.Vault
	log *slog.Logger
}

// NewSettings builds the settings service. log may be nil.
func NewSettings(st *store.Store, v *vault.Vault, log *slog.Logger) *Settings {
	if log == nil {
		log = slog.Default()
	}
	return &Settings{st: st, v: v, log: log}
}

// Defaults are the values of every setting key when nothing is stored.
// Keys without a sensible default are present with "".
var Defaults = map[string]string{
	model.SettingIdleLockSeconds:           "43200",
	model.SettingDefaultDomainID:           "",
	model.SettingDefaultDestinationID:      "",
	model.SettingDefaultPolicy:             model.PolicyUnrestricted,
	model.SettingDefaultForward:            "1",
	model.SettingDefaultAliasFormat:        model.AliasFormatWords,
	model.SettingDefaultKeepCopy:           "1",
	model.SettingPasswordLength:            strconv.Itoa(gen.DefaultLength),
	model.SettingPasswordSymbols:           "1",
	model.SettingDisplayNameMode:           "sender_at",
	model.SettingBannerEnabled:             "0",
	model.SettingReverseAliasIncludeSender: "0",
	model.SettingEgressMode:                "none",
	model.SettingRelayHost:                 "",
	model.SettingRelayPort:                 "587",
	model.SettingRelayUsername:             "",
	model.SettingRelayTLS:                  "starttls",
	model.SettingRelaySigns:                "0",
	model.SettingCFAccountID:               "",
	model.SettingCFAuthservID:              "",
}

// SecretKeys are the keys PUT /v1/secrets/{key} accepts.
var SecretKeys = []string{
	model.SecretCFAPIToken, model.SecretRelayPassword, model.SecretTwilioAuthToken, model.SecretTelnyxAPIKey, model.SecretSMSPIN,
}

// MaxSecretLen bounds a secret value.
const MaxSecretLen = 4096

// All returns every setting with defaults filled in.
func (s *Settings) All(ctx context.Context) (map[string]string, error) {
	stored, err := store.AllSettings(ctx, s.st.DB)
	if err != nil {
		return nil, err
	}
	return merged(stored), nil
}

func merged(stored map[string]string) map[string]string {
	out := make(map[string]string, len(Defaults))
	for k, d := range Defaults {
		if v, ok := stored[k]; ok {
			out[k] = v
		} else {
			out[k] = d
		}
	}
	return out
}

// Get returns one setting (default when unset); unknown keys are 404.
func (s *Settings) Get(ctx context.Context, key string) (string, error) {
	d, known := Defaults[key]
	if !known {
		return "", model.NotFound("setting")
	}
	v, ok, err := store.GetSetting(ctx, s.st.DB, key)
	if err != nil {
		return "", err
	}
	if !ok {
		return d, nil
	}
	return v, nil
}

// Set validates and stores a partial map, then returns the full map. A
// value equal to "" resets the key to its default. Changing
// idle_lock_seconds re-arms the vault timer at once.
func (s *Settings) Set(ctx context.Context, values map[string]string) (map[string]string, error) {
	clean := make(map[string]string, len(values))
	fields := map[string]string{}
	for k, v := range values {
		if _, known := Defaults[k]; !known {
			fields[k] = "unknown setting"
			continue
		}
		nv, msg := validateSetting(k, strings.TrimSpace(v))
		if msg != "" {
			fields[k] = msg
			continue
		}
		clean[k] = nv
	}
	if len(fields) > 0 {
		return nil, model.Invalid(fields)
	}
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		for k, v := range clean {
			if v == "" {
				if err := store.DeleteSetting(ctx, tx, k); err != nil {
					return err
				}
				continue
			}
			if err := store.SetSetting(ctx, tx, k, v); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	all, err := s.All(ctx)
	if err != nil {
		return nil, err
	}
	if _, changed := clean[model.SettingIdleLockSeconds]; changed && s.v != nil {
		secs, _ := strconv.Atoi(all[model.SettingIdleLockSeconds])
		s.v.SetIdleLock(time.Duration(secs) * time.Second)
	}
	return all, nil
}

// validateSetting returns the normalized value or a message for 422. ""
// always passes (reset to default).
func validateSetting(key, v string) (string, string) {
	if v == "" {
		return "", ""
	}
	oneOf := func(opts ...string) (string, string) {
		for _, o := range opts {
			if v == o {
				return v, ""
			}
		}
		return "", "must be one of " + strings.Join(opts, ", ")
	}
	flag := func() (string, string) {
		switch strings.ToLower(v) {
		case "1", "true", "on", "yes":
			return "1", ""
		case "0", "false", "off", "no":
			return "0", ""
		}
		return "", "must be 0 or 1"
	}
	intIn := func(lo, hi int) (string, string) {
		n, err := strconv.Atoi(v)
		if err != nil || n < lo || n > hi {
			return "", fmt.Sprintf("must be a number from %d to %d", lo, hi)
		}
		return strconv.Itoa(n), ""
	}
	switch key {
	case model.SettingIdleLockSeconds:
		n, err := strconv.Atoi(v)
		if err != nil || (n != 0 && (n < int(vault.MinIdleLock/time.Second) || n > int(vault.MaxIdleLock/time.Second))) {
			return "", "must be 0 or 60 to 604800"
		}
		return strconv.Itoa(n), ""
	case model.SettingDefaultDomainID, model.SettingDefaultDestinationID:
		if !ids.Valid(v) {
			return "", "must be an id"
		}
		return v, ""
	case model.SettingDefaultPolicy:
		return oneOf(model.PolicyUnrestricted, model.PolicyApproval, model.PolicyLocked)
	case model.SettingDefaultForward, model.SettingDefaultKeepCopy, model.SettingPasswordSymbols,
		model.SettingBannerEnabled, model.SettingReverseAliasIncludeSender, model.SettingRelaySigns:
		return flag()
	case model.SettingDefaultAliasFormat:
		return oneOf(model.AliasFormatWords, model.AliasFormatSite, model.AliasFormatChars, model.AliasFormatUUID)
	case model.SettingPasswordLength:
		return intIn(gen.MinPasswordLength, gen.MaxPasswordLength)
	case model.SettingDisplayNameMode:
		return oneOf("sender_at", "plain")
	case model.SettingEgressMode:
		// Direct egress is deferred to R2 (docs/SCOPE_R1.md).
		return oneOf("none", "relay")
	case model.SettingRelayPort:
		return intIn(1, 65535)
	case model.SettingRelayTLS:
		return oneOf("starttls", "implicit")
	case model.SettingRelayHost, model.SettingRelayUsername, model.SettingCFAccountID, model.SettingCFAuthservID:
		if len(v) > 253 || strings.ContainsAny(v, " \t\r\n") {
			return "", "must not contain spaces"
		}
		return v, ""
	}
	return v, ""
}

// Secrets lists every known secret key with whether it is set.
func (s *Settings) Secrets(ctx context.Context) ([]model.SecretInfo, error) {
	rows, err := store.ListSecrets(ctx, s.st.DB)
	if err != nil {
		return nil, err
	}
	have := map[string]int64{}
	for _, r := range rows {
		have[r.Key] = r.UpdatedAt
	}
	keys := append([]string(nil), SecretKeys...)
	sort.Strings(keys)
	out := make([]model.SecretInfo, 0, len(keys))
	for _, k := range keys {
		at, ok := have[k]
		out = append(out, model.SecretInfo{Key: k, Set: ok, UpdatedAt: at})
	}
	return out, nil
}

func knownSecret(key string) bool {
	for _, k := range SecretKeys {
		if k == key {
			return true
		}
	}
	return false
}

// SetSecret stores value S class under the service key; works while
// locked. Unknown keys and empty values are 422.
func (s *Settings) SetSecret(ctx context.Context, key, value string) error {
	fields := map[string]string{}
	if !knownSecret(key) {
		fields["key"] = "unknown secret"
	}
	if strings.TrimSpace(value) == "" {
		fields["value"] = "must not be empty"
	} else if len(value) > MaxSecretLen {
		fields["value"] = "too long"
	}
	if len(fields) > 0 {
		return model.Invalid(fields)
	}
	blob, err := s.v.EncS("secret", key, "value_senc", []byte(value))
	if err != nil {
		return err
	}
	return s.st.Tx(ctx, func(tx *sql.Tx) error { return store.PutSecret(ctx, tx, key, blob, store.Now()) })
}

// DeleteSecret removes a secret; unknown keys are 422, unset keys are fine.
func (s *Settings) DeleteSecret(ctx context.Context, key string) error {
	if !knownSecret(key) {
		return model.Invalid(map[string]string{"key": "unknown secret"})
	}
	return store.DeleteSecret(ctx, s.st.DB, key)
}

// Secret returns the plaintext of a stored secret for the services that use
// it (relay password, Cloudflare token); ok is false when unset. Works
// while locked.
func (s *Settings) Secret(ctx context.Context, key string) (value string, ok bool, err error) {
	row, err := store.GetSecret(ctx, s.st.DB, key)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", false, nil
		}
		return "", false, err
	}
	pt, err := s.v.DecS("secret", key, "value_senc", row.ValueSenc)
	if err != nil {
		return "", false, fmt.Errorf("secret %s: %w", key, err)
	}
	return string(pt), true, nil
}
