package cloudflare

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/SwathiMystery/veil/internal/backend"
	"github.com/SwathiMystery/veil/internal/backend/native"
	"github.com/SwathiMystery/veil/internal/dns"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
	"github.com/SwathiMystery/veil/internal/vault"
)

// Errors that map to HTTP through model.Error.
var (
	// ErrDestinationUnverified: Cloudflare returns 400 for a rule targeting
	// an address it has not verified; veil answers 409 first (section 7.2).
	ErrDestinationUnverified = model.Conflict("destination_unverified",
		"Cloudflare has not verified this destination yet. Open the mail Cloudflare sent and click the link.")
	// ErrRulesLimit: switching worker to rules with more than 200 aliases.
	ErrRulesLimit = model.Conflict("cf_rules_limit",
		"This zone would need more than 200 routing rules. Stay in worker mode or delete aliases first.")
)

// PollWindow is how long veil polls a Cloudflare address for verification.
const PollWindow = 24 * time.Hour

// Options configure the service shared by both Cloudflare backends.
type Options struct {
	Store *store.Store
	// Vault decrypts the cf_api_token secret and encrypts worker secrets.
	// Optional when Token is given and worker secrets are handled by the
	// caller.
	Vault *vault.Vault
	// Token returns the API token; SecretToken(Store, Vault) when nil.
	Token TokenFunc
	// AccountID returns the Cloudflare account id for destination
	// addresses; SettingAccountID(Store) when nil, with a fallback to the
	// account of the first zone the token can see.
	AccountID func(ctx context.Context) (string, error)
	// HTTP and BaseURL configure the API client (tests point BaseURL at an
	// httptest server).
	HTTP    *http.Client
	BaseURL string
	// Prober runs the DNS checks; dns.Default() when nil.
	Prober *dns.Prober
	// PublicURL is the veil public URL (worker reachability check and
	// wrangler.toml). Empty disables the worker_reachable check.
	PublicURL string
	// Egress returns the egress settings for the SPF expectation;
	// native.SettingsEgress(Store) when nil.
	Egress func(ctx context.Context) (native.Egress, error)
	// ServerIP is used for the SPF ip4 term with direct egress.
	ServerIP string
	Logger   *slog.Logger
	// Now is overridable for tests.
	Now func() time.Time
}

// Service implements backend.Backend for one of the two Cloudflare modes.
// Build one per mode with NewRules and NewWorker, or both with Register.
type Service struct {
	opts Options
	mode string
	log  *slog.Logger
}

var _ backend.Backend = (*Service)(nil)

func newService(opts Options, mode string) (*Service, error) {
	if opts.Store == nil {
		return nil, errors.New("cloudflare: store is required")
	}
	if opts.Token == nil {
		if opts.Vault == nil {
			return nil, errors.New("cloudflare: token source or vault is required")
		}
		opts.Token = SecretToken(opts.Store, opts.Vault)
	}
	if opts.AccountID == nil {
		opts.AccountID = SettingAccountID(opts.Store)
	}
	if opts.Prober == nil {
		opts.Prober = dns.Default()
	}
	if opts.Egress == nil {
		opts.Egress = native.SettingsEgress(opts.Store)
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Service{opts: opts, mode: mode, log: opts.Logger.With("backend", mode)}, nil
}

// NewRules builds the cloudflare_rules backend.
func NewRules(opts Options) (*Service, error) { return newService(opts, backend.CloudflareRules) }

// NewWorker builds the cloudflare_worker backend.
func NewWorker(opts Options) (*Service, error) {
	return newService(opts, backend.CloudflareWorker)
}

// Register builds both modes and registers them in reg. It returns the two
// services for callers that need the extra methods (worker setup, polling).
func Register(reg *backend.Registry, opts Options) (rules, worker *Service, err error) {
	rules, err = NewRules(opts)
	if err != nil {
		return nil, nil, err
	}
	worker, err = NewWorker(opts)
	if err != nil {
		return nil, nil, err
	}
	reg.Register(backend.CloudflareRules, rules)
	reg.Register(backend.CloudflareWorker, worker)
	return rules, worker, nil
}

// Mode returns the backend name this service implements.
func (s *Service) Mode() string { return s.mode }

// Client returns an API client bound to the current token.
func (s *Service) Client() *Client {
	return NewClient(s.opts.BaseURL, s.opts.HTTP, s.opts.Token)
}

// SecretToken reads the cf_api_token secret (S-class, AAD table "secret",
// id = key, column "value_senc"). A missing row yields "" so the client
// answers ErrTokenMissing.
func SecretToken(st *store.Store, v *vault.Vault) TokenFunc {
	return func(ctx context.Context) (string, error) {
		var blob []byte
		err := st.DB.QueryRowContext(ctx, `SELECT value_senc FROM secret WHERE key = ?`, model.SecretCFAPIToken).Scan(&blob)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return "", nil
			}
			return "", fmt.Errorf("cloudflare: read token secret: %w", err)
		}
		pt, err := v.DecS("secret", model.SecretCFAPIToken, "value_senc", blob)
		if err != nil {
			return "", fmt.Errorf("cloudflare: decrypt token secret: %w", err)
		}
		return strings.TrimSpace(string(pt)), nil
	}
}

// SettingAccountID reads the cf_account_id setting (plain text). Missing
// yields "" and the service falls back to the first zone's account.
func SettingAccountID(st *store.Store) func(ctx context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		var v string
		err := st.DB.QueryRowContext(ctx, `SELECT value FROM setting WHERE key = ?`, model.SettingCFAccountID).Scan(&v)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return "", nil
			}
			return "", fmt.Errorf("cloudflare: read account setting: %w", err)
		}
		return strings.TrimSpace(v), nil
	}
}

// accountID resolves the account for address calls.
func (s *Service) accountID(ctx context.Context, c *Client) (string, error) {
	id, err := s.opts.AccountID(ctx)
	if err != nil {
		return "", err
	}
	if id != "" {
		return id, nil
	}
	zones, err := c.Zones(ctx)
	if err != nil {
		return "", err
	}
	for _, z := range zones {
		if z.Account.ID != "" {
			return z.Account.ID, nil
		}
	}
	return "", ErrAccountMissing
}

// Zones lists the token's zones with their routing state, the body of GET
// /v1/cloudflare/zones. Routing status failures on one zone are reported as
// disabled rather than failing the whole list.
func (s *Service) Zones(ctx context.Context) ([]model.Zone, error) {
	c := s.Client()
	zones, err := c.Zones(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]model.Zone, 0, len(zones))
	for _, z := range zones {
		mz := model.Zone{ZoneID: z.ID, Name: z.Name, AccountID: z.Account.ID}
		if st, err := c.RoutingStatus(ctx, z.ID); err == nil {
			mz.EmailRoutingEnabled = st.Enabled
		} else if errors.Is(err, ErrRateLimited) {
			return nil, err
		} else {
			s.log.Debug("routing status", "zone", z.Name, "err", err)
		}
		out = append(out, mz)
	}
	return out, nil
}

// EnsureRouting enables Email Routing on the zone when it is off (POST
// /v1/domains for Cloudflare backends). It returns the final status.
func (s *Service) EnsureRouting(ctx context.Context, zoneID string) (*RoutingStatus, error) {
	c := s.Client()
	st, err := c.RoutingStatus(ctx, zoneID)
	if err != nil {
		return nil, err
	}
	if st.Enabled {
		return st, nil
	}
	return c.EnableRouting(ctx, zoneID)
}

// Caps per mode (sections 7.2 and 7.3).
func (s *Service) Caps() backend.Caps {
	if s.mode == backend.CloudflareWorker {
		return backend.Caps{Inbox: true, ReverseAlias: true, Policy: true, CatchAll: true, MaxAliases: 0}
	}
	return backend.Caps{MaxAliases: backend.CloudflareRulesLimit}
}

// domainOf loads the alias's domain and checks it has a zone.
func (s *Service) domainOf(ctx context.Context, a *model.Alias) (*model.Domain, error) {
	if a == nil {
		return nil, errors.New("cloudflare: nil alias")
	}
	dom, err := store.GetDomain(ctx, s.opts.Store.DB, a.DomainID)
	if err != nil {
		return nil, fmt.Errorf("cloudflare: domain of alias %s: %w", a.ID, err)
	}
	if dom.CFZoneID == "" {
		return nil, ErrZoneMissing
	}
	return dom, nil
}

// CreateAlias (rules mode) creates the literal rule and returns its id.
// Worker mode needs no rule; the catch-all delivers to the worker.
func (s *Service) CreateAlias(ctx context.Context, a *model.Alias, d *model.Destination) (string, error) {
	if a == nil {
		return "", errors.New("cloudflare: nil alias")
	}
	if s.mode == backend.CloudflareWorker {
		return "", nil
	}
	dom, err := s.domainOf(ctx, a)
	if err != nil {
		return "", err
	}
	if a.Status != model.AliasDisabled {
		if d == nil || d.CFVerifiedAt == 0 {
			return "", ErrDestinationUnverified
		}
	}
	dest := ""
	if d != nil {
		dest = d.Address
	}
	r, err := s.Client().CreateRule(ctx, dom.CFZoneID, RuleFor(a, dest))
	if err != nil {
		return "", err
	}
	return r.ID, nil
}

// UpdateAlias (rules mode) makes the rule match the alias: forward when
// active, drop when disabled, re-pointed to the destination. A missing
// rule (never created, or gone at Cloudflare) is created and its id stored
// on the alias row.
func (s *Service) UpdateAlias(ctx context.Context, a *model.Alias, d *model.Destination) error {
	if a == nil {
		return errors.New("cloudflare: nil alias")
	}
	if s.mode == backend.CloudflareWorker {
		return nil
	}
	if a.Status == model.AliasDeleted {
		return s.DeleteAlias(ctx, a, false)
	}
	dom, err := s.domainOf(ctx, a)
	if err != nil {
		return err
	}
	if a.Status == model.AliasActive && (d == nil || d.CFVerifiedAt == 0) {
		return ErrDestinationUnverified
	}
	dest := ""
	if d != nil {
		dest = d.Address
	}
	c := s.Client()
	want := RuleFor(a, dest)
	if a.CFRuleID != "" {
		_, err := c.UpdateRule(ctx, dom.CFZoneID, a.CFRuleID, want)
		if err == nil {
			return nil
		}
		if !errors.Is(err, ErrNotFound) {
			return err
		}
		s.log.Info("rule vanished, re-creating", "alias", a.ID, "rule", a.CFRuleID)
	}
	r, err := c.CreateRule(ctx, dom.CFZoneID, want)
	if err != nil {
		return err
	}
	a.CFRuleID = r.ID
	if err := store.SetAliasBackendRef(ctx, s.opts.Store.DB, a.ID, r.ID, s.opts.Now().Unix()); err != nil && !store.IsNoRows(err) {
		return err
	}
	return nil
}

// DeleteAlias (rules mode). Purge deletes the rule. Soft delete reads the
// catch-all: when it is disabled or drops, the rule is deleted (the address
// is dead and frees a slot); when it forwards or runs a worker, the rule is
// turned into a named drop so the dead alias does not leak into the
// catch-all. The alias row's cf_rule_id is updated to match.
func (s *Service) DeleteAlias(ctx context.Context, a *model.Alias, purge bool) error {
	if a == nil {
		return errors.New("cloudflare: nil alias")
	}
	if s.mode == backend.CloudflareWorker || a.CFRuleID == "" {
		return nil
	}
	dom, err := s.domainOf(ctx, a)
	if err != nil {
		return err
	}
	c := s.Client()
	if !purge {
		ca, err := c.GetCatchAll(ctx, dom.CFZoneID)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		if CatchAllShields(ca) {
			_, err := c.UpdateRule(ctx, dom.CFZoneID, a.CFRuleID, DropRule(a.ID, a.Address, true))
			if err == nil {
				return nil
			}
			if !errors.Is(err, ErrNotFound) {
				return err
			}
			r, err := c.CreateRule(ctx, dom.CFZoneID, DropRule(a.ID, a.Address, true))
			if err != nil {
				return err
			}
			a.CFRuleID = r.ID
			if err := store.SetAliasBackendRef(ctx, s.opts.Store.DB, a.ID, r.ID, s.opts.Now().Unix()); err != nil && !store.IsNoRows(err) {
				return err
			}
			return nil
		}
	}
	if err := c.DeleteRule(ctx, dom.CFZoneID, a.CFRuleID); err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	a.CFRuleID = ""
	if err := store.SetAliasBackendRef(ctx, s.opts.Store.DB, a.ID, "", s.opts.Now().Unix()); err != nil && !store.IsNoRows(err) {
		return err
	}
	return nil
}

// AddDestination registers the address at Cloudflare and returns the
// address id. An address Cloudflare already knows is reused. Callers
// usually want RegisterDestination, which also stores the id and the poll
// deadline.
func (s *Service) AddDestination(ctx context.Context, d *model.Destination) (string, error) {
	if d == nil {
		return "", errors.New("cloudflare: nil destination")
	}
	if d.Kind != model.DestinationEmail {
		return "", nil
	}
	c := s.Client()
	acct, err := s.accountID(ctx, c)
	if err != nil {
		return "", err
	}
	addr, err := c.CreateAddress(ctx, acct, d.Address)
	if err == nil {
		return addr.ID, nil
	}
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status == http.StatusTooManyRequests || ae.Status >= 500 {
		return "", err
	}
	// Any other 4xx may mean the address exists already; look it up.
	existing, lerr := c.ListAddresses(ctx, acct)
	if lerr != nil {
		return "", err
	}
	for _, e := range existing {
		if strings.EqualFold(e.Email, d.Address) {
			return e.ID, nil
		}
	}
	return "", err
}

// RegisterDestination calls AddDestination and stores cf_address_id and
// cf_poll_until = now + 24 h on the row (also the body of POST /resend).
// When Cloudflare reports the address verified already, the row is marked
// verified right away.
func (s *Service) RegisterDestination(ctx context.Context, d *model.Destination) error {
	id, err := s.AddDestination(ctx, d)
	if err != nil {
		return err
	}
	if id == "" {
		return nil
	}
	now := s.opts.Now()
	d.CFAddressID = id
	d.CFPollUntil = now.Add(PollWindow).Unix()
	d.CFVerifiedAt = 0
	if err := store.SetDestinationCF(ctx, s.opts.Store.DB, d.ID, id, d.CFPollUntil); err != nil {
		return err
	}
	ok, err := s.DestinationVerified(ctx, d)
	if err != nil {
		s.log.Debug("verification lookup after register", "destination", d.ID, "err", err)
		return nil
	}
	if ok {
		if err := store.MarkDestinationVerified(ctx, s.opts.Store.DB, d.ID, now.Unix(), true); err != nil {
			return err
		}
		d.CFVerifiedAt = now.Unix()
		if d.VerifiedAt == 0 {
			d.VerifiedAt = now.Unix()
		}
		d.CFPollUntil = 0
	}
	return nil
}

// DestinationVerified asks Cloudflare whether the address is verified.
func (s *Service) DestinationVerified(ctx context.Context, d *model.Destination) (bool, error) {
	if d == nil {
		return false, errors.New("cloudflare: nil destination")
	}
	if d.CFVerifiedAt != 0 {
		return true, nil
	}
	if d.CFAddressID == "" {
		return false, nil
	}
	c := s.Client()
	acct, err := s.accountID(ctx, c)
	if err != nil {
		return false, err
	}
	addr, err := c.GetAddress(ctx, acct, d.CFAddressID)
	if err != nil {
		return false, err
	}
	return addr.IsVerified(), nil
}

// RemoveDestination deletes the Cloudflare address of a destination (DELETE
// /v1/destinations/{id}); a missing address is not an error.
func (s *Service) RemoveDestination(ctx context.Context, d *model.Destination) error {
	if d == nil || d.CFAddressID == "" {
		return nil
	}
	c := s.Client()
	acct, err := s.accountID(ctx, c)
	if err != nil {
		return err
	}
	if err := c.DeleteAddress(ctx, acct, d.CFAddressID); err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	return nil
}

// Spec builds the dns.Spec of a Cloudflare domain.
func (s *Service) Spec(ctx context.Context, dom *model.Domain) (dns.Spec, error) {
	eg, err := s.opts.Egress(ctx)
	if err != nil {
		return dns.Spec{}, err
	}
	return dns.Spec{
		Name:         dom.Name,
		Backend:      s.mode,
		ServerIP:     s.opts.ServerIP,
		Egress:       eg.Mode,
		RelayInclude: eg.RelayInclude,
		DKIMSelector: dom.DKIMSelector,
		DKIMPubTXT:   dom.DKIMPubTXT,
	}, nil
}

// Records returns the records the user must publish for dom.
func (s *Service) Records(ctx context.Context, dom *model.Domain) ([]dns.Record, error) {
	spec, err := s.Spec(ctx, dom)
	if err != nil {
		return nil, err
	}
	return dns.Records(spec), nil
}

// DNSChecks runs cf_routing, mx, spf, dkim (when a key exists), dmarc and,
// in worker mode, cf_catch_all and worker_reachable. Provider checks
// degrade to a failed row with help when the token is missing or the API
// is unreachable; the DNS rows still run.
func (s *Service) DNSChecks(ctx context.Context, dom *model.Domain) ([]backend.Check, error) {
	if dom == nil {
		return nil, errors.New("cloudflare: nil domain")
	}
	spec, err := s.Spec(ctx, dom)
	if err != nil {
		return nil, err
	}
	p := s.opts.Prober
	c := s.Client()
	var checks []backend.Check

	routing := backend.Check{Name: dns.CheckCFRouting, Expected: "enabled",
		Help: "Enable Email Routing for the zone in the Cloudflare dashboard (Email, Email Routing) or re-create the domain in veil."}
	mxWant := dns.MXWant{Suffix: dns.CloudflareMXSuffix}
	var apiErr error
	if dom.CFZoneID == "" {
		routing.Found = "no zone id"
		routing.Help = "This domain has no Cloudflare zone id. Re-create it from the zone picker."
	} else if st, err := c.RoutingStatus(ctx, dom.CFZoneID); err != nil {
		apiErr = err
		routing.Found = apiFailure(err)
		routing.Help = apiHelp(err)
	} else {
		routing.Found = st.Status
		if routing.Found == "" {
			routing.Found = map[bool]string{true: "enabled", false: "disabled"}[st.Enabled]
		}
		routing.OK = st.Enabled
		if routing.OK {
			routing.Help = ""
		}
		if recs, err := c.RoutingDNS(ctx, dom.CFZoneID); err == nil {
			var hosts []string
			for _, r := range recs {
				if strings.EqualFold(r.Type, "MX") && r.Content != "" {
					hosts = append(hosts, r.Content)
				}
			}
			if len(hosts) > 0 {
				mxWant = dns.MXWant{Hosts: hosts, Suffix: dns.CloudflareMXSuffix}
			}
		}
	}
	checks = append(checks, routing)
	if len(mxWant.Hosts) == 0 {
		mxWant.Hosts = dns.CloudflareMXHosts
	}
	checks = append(checks, dns.CheckMX(ctx, p, dom.Name, mxWant))
	checks = append(checks, dns.CheckSPF(ctx, p, dom.Name, dns.SPF(spec)))
	if dom.DKIMPubTXT != "" {
		checks = append(checks, dns.CheckDKIM(ctx, p, dom.DKIMSelector, dom.Name, dom.DKIMPubTXT))
	}
	checks = append(checks, dns.CheckDMARC(ctx, p, dom.Name))

	if s.mode == backend.CloudflareWorker {
		ca := backend.Check{Name: dns.CheckCFCatchAll, Expected: "worker " + WorkerName + ", enabled",
			Help: "Run reconcile on this domain; veil sets the catch-all to the worker. Then deploy the worker with wrangler."}
		if dom.CFZoneID == "" {
			ca.Found = "no zone id"
		} else if apiErr != nil {
			ca.Found = apiFailure(apiErr)
			ca.Help = apiHelp(apiErr)
		} else if cur, err := c.GetCatchAll(ctx, dom.CFZoneID); err != nil {
			ca.Found = apiFailure(err)
			ca.Help = apiHelp(err)
		} else {
			ca.Found = describeCatchAll(cur)
			ca.OK = IsWorkerCatchAll(cur)
			if ca.OK {
				ca.Help = ""
			}
		}
		checks = append(checks, ca)
		checks = append(checks, s.workerReachable(ctx))
	}
	return checks, nil
}

// Required lists the checks dns_ok depends on per mode: routing, mx and
// spf; dkim when a key exists; catch-all and reachability in worker mode.
// DMARC is recommended.
func (s *Service) Required(dom *model.Domain) []string {
	req := []string{dns.CheckCFRouting, dns.CheckMXName, dns.CheckSPFName}
	if dom != nil && dom.DKIMPubTXT != "" {
		req = append(req, dns.CheckDKIMName)
	}
	if s.mode == backend.CloudflareWorker {
		req = append(req, dns.CheckCFCatchAll)
		if s.opts.PublicURL != "" {
			req = append(req, dns.CheckWorkerReach)
		}
	}
	return req
}

// workerReachable probes the veil public URL the way the worker would. Any
// HTTP answer below 500 passes: the ingress route rejects an unsigned GET,
// which still proves the URL reaches this veil.
func (s *Service) workerReachable(ctx context.Context) backend.Check {
	c := backend.Check{Name: dns.CheckWorkerReach, Expected: strings.TrimSuffix(s.opts.PublicURL, "/") + "/ingress/cloudflare"}
	if s.opts.PublicURL == "" {
		c.Expected = "a public https URL"
		c.Found = "public_url is not set"
		c.Help = "Set public_url to the address the worker can reach (a VPS with TLS or a Cloudflare Tunnel) and restart veil."
		return c
	}
	hc := s.opts.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Expected, nil)
	if err != nil {
		c.Found = err.Error()
		return c
	}
	resp, err := hc.Do(req)
	if err != nil {
		c.Found = "unreachable: " + err.Error()
		c.Help = "The public URL did not answer from this server. Check DNS, TLS and the reverse proxy or tunnel. Note that the check runs from veil itself, so a firewall that only blocks the outside world is not detected here."
		return c
	}
	resp.Body.Close()
	c.Found = fmt.Sprintf("HTTP %d", resp.StatusCode)
	c.OK = resp.StatusCode < 500
	if !c.OK {
		c.Help = "The public URL answered with a server error. Check the reverse proxy configuration."
	}
	return c
}

func apiFailure(err error) string {
	switch {
	case errors.Is(err, ErrTokenMissing):
		return "no API token"
	case errors.Is(err, ErrRateLimited):
		return "Cloudflare rate limit, try again shortly"
	}
	var ae *APIError
	if errors.As(err, &ae) {
		return fmt.Sprintf("API error HTTP %d", ae.Status)
	}
	return "API unreachable: " + err.Error()
}

func apiHelp(err error) string {
	if errors.Is(err, ErrTokenMissing) {
		return "Add a Cloudflare API token under Settings, Secrets with Zone Read, Email Routing Rules Edit and Email Routing Addresses Edit."
	}
	var ae *APIError
	if errors.As(err, &ae) && (ae.Status == http.StatusUnauthorized || ae.Status == http.StatusForbidden) {
		return "The Cloudflare API token was rejected. Check that it is valid and has Zone Read, Email Routing Rules Edit and Email Routing Addresses Edit."
	}
	return "Cloudflare could not be reached from the server. Try again."
}

func describeCatchAll(r *Rule) string {
	if r == nil {
		return "none"
	}
	state := "enabled"
	if !r.Enabled {
		state = "disabled"
	}
	acts := describeActions(*r)
	if len(acts) == 0 {
		return state
	}
	return strings.Join(acts, ", ") + ", " + state
}
