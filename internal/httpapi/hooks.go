package httpapi

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	cfbackend "github.com/SwathiMystery/veil/internal/backend/cloudflare"
	"github.com/SwathiMystery/veil/internal/mail"
	cfingress "github.com/SwathiMystery/veil/internal/mail/ingress/cloudflare"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
	"github.com/SwathiMystery/veil/internal/vault"
)

// Ingress and hook routes of docs/SPEC.md section 6 ("Ingress and hooks").
// They are public and signature verified; nothing here reads a cookie or
// checks CSRF. POST /ingress/cloudflare is the worker ingress of section
// 7.3 (internal/mail/ingress/cloudflare); the Twilio and Telnyx hooks are
// R2 and answer 404 until then.

// phoneHooks are the R2 routes that must exist as paths but do nothing yet.
var phoneHooks = []string{
	"/hooks/twilio/sms",
	"/hooks/twilio/voice",
	"/hooks/twilio/voice/whisper",
	"/hooks/twilio/voice/accept",
	"/hooks/twilio/voice/status",
	"/hooks/twilio/voice/voicemail",
	"/hooks/twilio/status",
	"/hooks/telnyx",
}

func init() {
	Register(AreaFunc(func(mux *http.ServeMux, d Deps) {
		Handle(mux, d, "POST /ingress/cloudflare", P, cloudflareIngress(d))
		for _, p := range phoneHooks {
			Handle(mux, d, "POST "+p, P, func(w http.ResponseWriter, r *http.Request) {
				WriteError(w, &model.Error{Status: http.StatusNotFound, Code: "not_found", Message: "Phone hooks arrive in a later release."})
			})
		}
	}))
}

// cloudflareIngress builds the worker ingress handler from Deps. The mail
// engine must implement mail.Pipeline (the *mail.Engine does); without it,
// or without a store and vault to look secrets up, the route answers 503
// so the worker retries or falls back instead of bouncing.
func cloudflareIngress(d Deps) http.HandlerFunc {
	pipeline, ok := d.Mail.(mail.Pipeline)
	if !ok || d.Store == nil || d.Vault == nil {
		return func(w http.ResponseWriter, r *http.Request) {
			WriteError(w, notConfigured)
		}
	}
	log := d.Logger
	if log == nil {
		log = slog.Default()
	}
	h, err := cfingress.New(cfingress.Options{
		Secrets:  WorkerSecretLookup(d.Store, d.Vault),
		Pipeline: pipeline,
		Dedupe:   cfingress.NewStoreDedupe(d.Store),
		Logger:   log,
	})
	if err != nil {
		log.Error("cloudflare ingress not mounted", "err", err)
		return func(w http.ResponseWriter, r *http.Request) {
			WriteError(w, notConfigured)
		}
	}
	return h.ServeHTTP
}

// WorkerSecretLookup returns the cloudflare ingress SecretLookup over the
// domain table and the vault: the domain row whose name or reply_domain is
// the recipient's domain must use the cloudflare_worker backend and hold a
// worker secret. The reply_domain match matters because reverse aliases are
// ra+<token>@<reply_domain>, and the pipeline routes them by the same rule
// (store.GetDomainByHost). The returned key is cloudflare.WorkerHMACKey of the
// decrypted bytes (the base64 text the worker holds in VEIL_SECRET), so the
// HMAC matches what the worker computes.
func WorkerSecretLookup(st *store.Store, v *vault.Vault) cfingress.SecretLookup {
	return cfingress.SecretFunc(func(ctx context.Context, domain string) ([]byte, error) {
		name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
		if name == "" {
			return nil, cfingress.ErrUnknownDomain
		}
		dom, err := store.GetDomainByHost(ctx, st.DB, name)
		if err != nil {
			if store.IsNoRows(err) {
				return nil, fmt.Errorf("%w: %s", cfingress.ErrUnknownDomain, name)
			}
			return nil, err
		}
		if dom.Backend != model.BackendCloudflareWorker || len(dom.WorkerSecretSenc) == 0 {
			return nil, fmt.Errorf("%w: %s is not a worker mode domain with a secret", cfingress.ErrUnknownDomain, name)
		}
		raw, err := v.DecS("domain", dom.ID, "worker_secret_senc", dom.WorkerSecretSenc)
		if err != nil {
			return nil, fmt.Errorf("decrypt worker secret for %s: %w", name, err)
		}
		return cfbackend.WorkerHMACKey(raw), nil
	})
}
