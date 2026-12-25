package cloudflare

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/SwathiMystery/veil/internal/backend"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
)

// WorkerSecretLen is the HMAC key length for /ingress/cloudflare.
const WorkerSecretLen = 32

// WorkerScript is the Email Worker of section 7.3, served by GET
// /v1/domains/{id}/worker. deploy/cloudflare/worker.js (ingress step) is
// the same text; keep both in step.
const WorkerScript = `// veil Cloudflare Email Worker: posts every message to veil, signed with HMAC.
// Deploy with wrangler using the wrangler.toml veil prints. Secrets:
//   VEIL_URL      the veil public URL, for example https://veil.example.com
//   VEIL_SECRET   the worker secret shown once when the domain was created
//   VEIL_FALLBACK optional, a Cloudflare-verified address that receives mail
//                 when veil is unreachable (this bypasses veil's policy)
function hex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function hmacHex(secret, data) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(data)));
}
export default {
  async email(msg, env) {
    const raw = new Uint8Array(await new Response(msg.raw).arrayBuffer());
    const ts = String(Math.floor(Date.now() / 1000));
    const bodyHash = hex(await crypto.subtle.digest("SHA-256", raw));
    const sig = await hmacHex(env.VEIL_SECRET, ts + "\n" + msg.from + "\n" + msg.to + "\n" + bodyHash);
    let r;
    try {
      r = await fetch(env.VEIL_URL + "/ingress/cloudflare", {
        method: "POST", body: raw,
        headers: { "content-type": "message/rfc822", "x-veil-ts": ts, "x-veil-from": msg.from,
                   "x-veil-to": msg.to, "x-veil-sig": sig } });
    } catch (e) { r = null; }
    if (r && r.ok) return;
    if (r && r.status === 550) { msg.setReject("No such address"); return; }
    if (env.VEIL_FALLBACK) { await msg.forward(env.VEIL_FALLBACK); return; }
    throw new Error("veil unreachable");   // Cloudflare refuses the message; the sending server is told
  }
};
`

// NewWorkerSecret returns 32 random bytes and their base64 form (the value
// shown once and pasted into wrangler secret put VEIL_SECRET). The worker
// uses the base64 text as the HMAC key, so veil must do the same: the
// ingress handler keys HMAC with []byte(shown), which equals the stored
// bytes through SecretString.
func NewWorkerSecret() (raw []byte, shown string, err error) {
	raw = make([]byte, WorkerSecretLen)
	if _, err := rand.Read(raw); err != nil {
		return nil, "", fmt.Errorf("cloudflare: worker secret: %w", err)
	}
	return raw, base64.StdEncoding.EncodeToString(raw), nil
}

// SecretString renders stored secret bytes the way the worker sees them.
func SecretString(raw []byte) string {
	return base64.StdEncoding.EncodeToString(raw)
}

// WorkerHMACKey is the key /ingress/cloudflare must use with HMAC-SHA256:
// the base64 text of the stored bytes, because that text is what the
// worker holds in VEIL_SECRET and feeds to crypto.subtle.
func WorkerHMACKey(raw []byte) []byte {
	return []byte(SecretString(raw))
}

// RotateWorkerSecret generates a new secret, stores it S-class on the
// domain (AAD table "domain", id, column "worker_secret_senc") and returns
// the base64 value to show once. Vault is required.
func (s *Service) RotateWorkerSecret(ctx context.Context, dom *model.Domain) (string, error) {
	if dom == nil {
		return "", errors.New("cloudflare: nil domain")
	}
	if s.opts.Vault == nil {
		return "", errors.New("cloudflare: vault is required to store the worker secret")
	}
	raw, shown, err := NewWorkerSecret()
	if err != nil {
		return "", err
	}
	blob, err := s.opts.Vault.EncS("domain", dom.ID, "worker_secret_senc", raw)
	if err != nil {
		return "", fmt.Errorf("cloudflare: encrypt worker secret: %w", err)
	}
	if err := store.SetDomainWorkerSecret(ctx, s.opts.Store.DB, dom.ID, blob); err != nil {
		return "", err
	}
	dom.WorkerSecretSenc = blob
	return shown, nil
}

// WorkerSecret decrypts the domain's worker secret (the ingress handler
// recomputes the HMAC with SecretString of these bytes).
func (s *Service) WorkerSecret(dom *model.Domain) ([]byte, error) {
	if dom == nil || len(dom.WorkerSecretSenc) == 0 {
		return nil, errors.New("cloudflare: domain has no worker secret")
	}
	if s.opts.Vault == nil {
		return nil, errors.New("cloudflare: vault is required to read the worker secret")
	}
	raw, err := s.opts.Vault.DecS("domain", dom.ID, "worker_secret_senc", dom.WorkerSecretSenc)
	if err != nil {
		return nil, fmt.Errorf("cloudflare: decrypt worker secret: %w", err)
	}
	return raw, nil
}

// WranglerTOML renders the wrangler configuration for a domain.
func WranglerTOML(domainName, publicURL string) string {
	publicURL = strings.TrimSuffix(strings.TrimSpace(publicURL), "/")
	if publicURL == "" {
		publicURL = "https://veil.example.com"
	}
	return fmt.Sprintf(`# wrangler.toml for the veil email worker of %s
# Deploy: wrangler deploy
# Then set the secrets:
#   wrangler secret put VEIL_SECRET      (the worker secret veil showed once)
#   wrangler secret put VEIL_FALLBACK    (optional; a Cloudflare-verified address, bypasses veil policy)
name = "%s"
main = "worker.js"
compatibility_date = "2024-11-01"

[vars]
VEIL_URL = %q
`, domainName, WorkerName, publicURL)
}

// Bundle is the body of GET /v1/domains/{id}/worker.
func (s *Service) Bundle(dom *model.Domain) *model.WorkerBundle {
	return &model.WorkerBundle{
		Script:       WorkerScript,
		WranglerToml: WranglerTOML(dom.Name, s.opts.PublicURL),
		SecretSet:    len(dom.WorkerSecretSenc) > 0,
	}
}

// SetupWorker switches a zone to worker mode: Email Routing is enabled when
// off, the catch-all is pointed at the worker and every veil rule of the
// zone is deleted (section 7.3). It returns the number of rules removed and
// clears cf_rule_id on the domain's aliases.
func (s *Service) SetupWorker(ctx context.Context, dom *model.Domain) (removed int, err error) {
	if dom == nil {
		return 0, errors.New("cloudflare: nil domain")
	}
	if dom.CFZoneID == "" {
		return 0, ErrZoneMissing
	}
	c := s.Client()
	if _, err := s.EnsureRouting(ctx, dom.CFZoneID); err != nil {
		return 0, err
	}
	cur, err := c.GetCatchAll(ctx, dom.CFZoneID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return 0, err
	}
	if !IsWorkerCatchAll(cur) {
		if _, err := c.SetCatchAll(ctx, dom.CFZoneID, CatchAllWorker()); err != nil {
			return 0, err
		}
	}
	rules, err := c.ListRules(ctx, dom.CFZoneID)
	if err != nil {
		return 0, err
	}
	for _, r := range rules {
		if _, _, ok := ParseRuleName(r.Name); !ok {
			continue
		}
		if err := c.DeleteRule(ctx, dom.CFZoneID, r.ID); err != nil && !errors.Is(err, ErrNotFound) {
			return removed, err
		}
		removed++
	}
	aliases, err := store.AliasesForDomain(ctx, s.opts.Store.DB, dom.ID)
	if err != nil {
		return removed, err
	}
	now := s.opts.Now().Unix()
	for _, a := range aliases {
		if a.CFRuleID == "" {
			continue
		}
		if err := store.SetAliasBackendRef(ctx, s.opts.Store.DB, a.ID, "", now); err != nil && !store.IsNoRows(err) {
			return removed, err
		}
	}
	if err := store.SetDomainRulesCount(ctx, s.opts.Store.DB, dom.ID, int64(len(rules)-removed), now); err != nil && !store.IsNoRows(err) {
		return removed, err
	}
	return removed, nil
}

// SetupRules switches a zone to rules mode: a rule is created for every
// non-deleted alias without one (forward when active and the destination is
// Cloudflare-verified, drop when disabled) and the catch-all is disabled.
// It fails with ErrRulesLimit before touching Cloudflare when the zone
// would exceed 200 rules. Aliases whose destination is not verified at
// Cloudflare get backend_error set and are counted in skipped.
func (s *Service) SetupRules(ctx context.Context, dom *model.Domain) (created, skipped int, err error) {
	if dom == nil {
		return 0, 0, errors.New("cloudflare: nil domain")
	}
	if dom.CFZoneID == "" {
		return 0, 0, ErrZoneMissing
	}
	c := s.Client()
	aliases, err := store.AliasesForDomain(ctx, s.opts.Store.DB, dom.ID)
	if err != nil {
		return 0, 0, err
	}
	rules, err := c.ListRules(ctx, dom.CFZoneID)
	if err != nil {
		return 0, 0, err
	}
	have := map[string]Rule{} // alias id to existing rule
	foreign := 0
	for _, r := range rules {
		id, _, ok := ParseRuleName(r.Name)
		if !ok {
			foreign++
			continue
		}
		have[id] = r
	}
	need := 0
	for _, a := range aliases {
		if a.Status != model.AliasDeleted {
			need++
		}
	}
	if need+foreign > backend.CloudflareRulesLimit {
		return 0, 0, ErrRulesLimit
	}
	if _, err := s.EnsureRouting(ctx, dom.CFZoneID); err != nil {
		return 0, 0, err
	}
	now := s.opts.Now().Unix()
	dests := map[string]*model.Destination{}
	for _, a := range aliases {
		if a.Status == model.AliasDeleted {
			continue
		}
		if _, ok := have[a.ID]; ok {
			if a.CFRuleID != have[a.ID].ID {
				if err := store.SetAliasBackendRef(ctx, s.opts.Store.DB, a.ID, have[a.ID].ID, now); err != nil && !store.IsNoRows(err) {
					return created, skipped, err
				}
			}
			continue
		}
		var rule Rule
		if a.Status == model.AliasDisabled {
			rule = DropRule(a.ID, a.Address, false)
		} else {
			d, ok := dests[a.DestinationID]
			if !ok {
				d, err = store.GetDestination(ctx, s.opts.Store.DB, a.DestinationID)
				if err != nil {
					return created, skipped, err
				}
				dests[a.DestinationID] = d
			}
			if d.CFVerifiedAt == 0 {
				skipped++
				if err := store.SetAliasBackendError(ctx, s.opts.Store.DB, a.ID, ErrDestinationUnverified.Message); err != nil && !store.IsNoRows(err) {
					return created, skipped, err
				}
				continue
			}
			rule = ForwardRule(a.ID, a.Address, d.Address)
		}
		r, err := c.CreateRule(ctx, dom.CFZoneID, rule)
		if err != nil {
			return created, skipped, err
		}
		created++
		if err := store.SetAliasBackendRef(ctx, s.opts.Store.DB, a.ID, r.ID, now); err != nil && !store.IsNoRows(err) {
			return created, skipped, err
		}
	}
	cur, err := c.GetCatchAll(ctx, dom.CFZoneID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return created, skipped, err
	}
	if IsWorkerCatchAll(cur) {
		if _, err := c.SetCatchAll(ctx, dom.CFZoneID, CatchAllDisabled()); err != nil {
			return created, skipped, err
		}
	}
	if err := store.SetDomainRulesCount(ctx, s.opts.Store.DB, dom.ID, int64(len(rules)+created), now); err != nil && !store.IsNoRows(err) {
		return created, skipped, err
	}
	return created, skipped, nil
}
