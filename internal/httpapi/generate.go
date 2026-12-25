package httpapi

// Generator routes of docs/SPEC.md section 6: nothing here is stored. The
// password body is optional; an empty body means the section 6 defaults.

import (
	"net/http"
	"strings"

	"github.com/SwathiMystery/veil/internal/gen"
	"github.com/SwathiMystery/veil/internal/model"
)

func init() { Register(AreaFunc(registerGenerate)) }

// registerGenerate registers this file's routes.
func registerGenerate(mux *http.ServeMux, d Deps) {
	Handle(mux, d, "POST /v1/generate/password", S|E|C, generatePassword(d))
	Handle(mux, d, "POST /v1/generate/username", S|E|C, generateUsername(d))
	Handle(mux, d, "POST /v1/generate/alias", S|E|C, generateAlias(d))
}

// generatePassword is POST /v1/generate/password.
func generatePassword(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		opts := gen.DefaultPasswordOptions()
		if r.ContentLength != 0 {
			// A supplied body replaces the defaults wholesale, as the
			// section 6 example does (every class flag is explicit).
			opts = model.PasswordOptions{}
			if err := readJSONOptional(w, r, &opts); err != nil {
				WriteError(w, err)
				return
			}
			if opts.Passphrase == nil && !opts.Upper && !opts.Lower && !opts.Digits && !opts.Symbols && opts.Length == 0 {
				opts = gen.DefaultPasswordOptions()
			}
		}
		if d.Identity == nil {
			WriteError(w, errNoIdentity)
			return
		}
		value, err := d.Identity.GeneratePassword(opts)
		if err != nil {
			WriteError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, generateValue{value})
	}
}

// generateUsername is POST /v1/generate/username.
func generateUsername(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Identity == nil {
			WriteError(w, errNoIdentity)
			return
		}
		value, err := d.Identity.GenerateUsername()
		if err != nil {
			WriteError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, generateValue{value})
	}
}

// generateAlias is POST /v1/generate/alias: a preview local part for a
// domain and format.
func generateAlias(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			DomainID string `json:"domain_id"`
			Format   string `json:"format"`
			Site     string `json:"site"`
		}
		if err := readJSONOptional(w, r, &body); err != nil {
			WriteError(w, err)
			return
		}
		if d.Alias == nil {
			WriteError(w, errNoAlias)
			return
		}
		local, address, err := d.Alias.Preview(r.Context(), strings.TrimSpace(body.DomainID), strings.TrimSpace(body.Format), strings.TrimSpace(body.Site))
		if err != nil {
			WriteError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, struct {
			LocalPart string `json:"local_part"`
			Address   string `json:"address"`
		}{local, address})
	}
}
