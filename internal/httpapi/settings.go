package httpapi

// Settings, secrets and the egress test of docs/SPEC.md section 6. Values
// travel as strings; a PATCH may send numbers or booleans and they are
// rendered the way the UI sends them ("1"/"0" for booleans).

import (
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/SwathiMystery/veil/internal/identity"
	"github.com/SwathiMystery/veil/internal/model"
)

func init() { Register(AreaFunc(registerSettings)) }

// registerSettings registers this file's routes.
func registerSettings(mux *http.ServeMux, d Deps) {
	Handle(mux, d, "GET /v1/settings", S|E|C, settingsGet(d))
	Handle(mux, d, "PATCH /v1/settings", S|C, settingsPatch(d))
	Handle(mux, d, "GET /v1/secrets", S|C, secretsList(d))
	Handle(mux, d, "PUT /v1/secrets/{key}", S|C, secretsPut(d))
	Handle(mux, d, "DELETE /v1/secrets/{key}", S|C, secretsDelete(d))
	Handle(mux, d, "POST /v1/egress/test", S|C, egressTest(d))
}

var errNoSettings = &model.Error{Status: http.StatusInternalServerError, Code: "internal", Message: "The settings service is not configured."}

// Audit events of this area.
const (
	eventSettingsChange = "settings_change"
	eventSecretSet      = "secret_set"
	eventSecretDelete   = "secret_delete"
	eventEgressTest     = "egress_test"
)

// settingsGet is GET /v1/settings.
func settingsGet(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Settings == nil {
			WriteError(w, errNoSettings)
			return
		}
		all, err := d.Settings.All(r.Context())
		if err != nil {
			WriteError(w, err)
			return
		}
		if all == nil {
			all = map[string]string{}
		}
		WriteJSON(w, http.StatusOK, all)
	}
}

// settingValue renders a JSON scalar as the stored string form.
func settingValue(raw json.RawMessage) (string, bool) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", false
	}
	switch t := v.(type) {
	case nil:
		return "", true
	case string:
		return t, true
	case bool:
		if t {
			return "1", true
		}
		return "0", true
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64), true
	}
	return "", false
}

// settingsPatch is PATCH /v1/settings.
func settingsPatch(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body map[string]json.RawMessage
		if err := ReadJSON(w, r, &body); err != nil {
			WriteError(w, err)
			return
		}
		if d.Settings == nil {
			WriteError(w, errNoSettings)
			return
		}
		values := make(map[string]string, len(body))
		bad := map[string]string{}
		keys := make([]string, 0, len(body))
		for k, raw := range body {
			s, ok := settingValue(raw)
			if !ok {
				bad[k] = "must be a string, number or boolean"
				continue
			}
			values[k] = s
			keys = append(keys, k)
		}
		if len(bad) > 0 {
			WriteError(w, model.Invalid(bad))
			return
		}
		ctx := r.Context()
		all, err := d.Settings.Set(ctx, values)
		if err != nil {
			WriteError(w, err)
			return
		}
		if all == nil {
			all = map[string]string{}
		}
		sort.Strings(keys)
		logEvent(ctx, d, eventSettingsChange, strings.Join(keys, ","))
		WriteJSON(w, http.StatusOK, all)
	}
}

// secretsList is GET /v1/secrets.
func secretsList(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Settings == nil {
			WriteError(w, errNoSettings)
			return
		}
		list, err := d.Settings.Secrets(r.Context())
		if err != nil {
			WriteError(w, err)
			return
		}
		WriteArray(w, list)
	}
}

// knownSecret reports whether key is one PUT /v1/secrets/{key} accepts.
func knownSecret(key string) bool {
	for _, k := range identity.SecretKeys {
		if k == key {
			return true
		}
	}
	return false
}

// secretsPut is PUT /v1/secrets/{key}.
func secretsPut(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Value string `json:"value"`
		}
		if err := ReadJSON(w, r, &body); err != nil {
			WriteError(w, err)
			return
		}
		key := r.PathValue("key")
		if !knownSecret(key) {
			WriteError(w, model.Invalid(map[string]string{"key": "must be one of " + strings.Join(identity.SecretKeys, ", ")}))
			return
		}
		if body.Value == "" {
			WriteError(w, model.Invalid(map[string]string{"value": "required"}))
			return
		}
		if d.Settings == nil {
			WriteError(w, errNoSettings)
			return
		}
		ctx := r.Context()
		if err := d.Settings.SetSecret(ctx, key, body.Value); err != nil {
			WriteError(w, err)
			return
		}
		logEvent(ctx, d, eventSecretSet, key)
		NoContent(w)
	}
}

// secretsDelete is DELETE /v1/secrets/{key}.
func secretsDelete(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("key")
		if !knownSecret(key) {
			WriteError(w, model.Invalid(map[string]string{"key": "must be one of " + strings.Join(identity.SecretKeys, ", ")}))
			return
		}
		if d.Settings == nil {
			WriteError(w, errNoSettings)
			return
		}
		ctx := r.Context()
		if err := d.Settings.DeleteSecret(ctx, key); err != nil {
			WriteError(w, err)
			return
		}
		logEvent(ctx, d, eventSecretDelete, key)
		NoContent(w)
	}
}

// egressTest is POST /v1/egress/test.
func egressTest(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			To string `json:"to"`
		}
		if err := ReadJSON(w, r, &body); err != nil {
			WriteError(w, err)
			return
		}
		to := strings.TrimSpace(body.To)
		if to == "" {
			WriteError(w, model.Invalid(map[string]string{"to": "required"}))
			return
		}
		if d.Mail == nil {
			WriteError(w, errNoMail)
			return
		}
		ctx := r.Context()
		ok, detail, err := d.Mail.TestEgress(ctx, to)
		if err != nil {
			WriteError(w, err)
			return
		}
		logEvent(ctx, d, eventEgressTest, to)
		WriteJSON(w, http.StatusOK, struct {
			OK     bool   `json:"ok"`
			Detail string `json:"detail"`
		}{ok, detail})
	}
}
