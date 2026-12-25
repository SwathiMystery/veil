package native

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"

	"github.com/SwathiMystery/veil/internal/backend"
	"github.com/SwathiMystery/veil/internal/dns"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/store"
)

// Egress is what the DNS builders need to know about outbound mail. It is
// read from the setting table (egress_mode, relay_host and the optional
// relay_spf_include free-text override) by SettingsEgress.
type Egress struct {
	Mode string
	// RelayHost is the relay_host setting (host or host:port).
	RelayHost string
	// RelayInclude is the resolved SPF include (dns.RelayInclude).
	RelayInclude string
}

// SettingRelaySPFInclude is the free-text SPF include override of section
// 7.4. The spec names no key for it; this one is read as plain text from
// the setting table.
const SettingRelaySPFInclude = "relay_spf_include"

// Options configure the backend.
type Options struct {
	Store *store.Store
	// Prober runs the DNS lookups; dns.Default() when nil.
	Prober *dns.Prober
	// SMTPHostname is the smtp_hostname config value, the MX host.
	SMTPHostname string
	// ServerIP is the public address of the server when known (for SPF
	// ip4 terms and PTR). When empty the PTR check resolves SMTPHostname.
	ServerIP string
	// Egress returns the current egress settings; SettingsEgress(store)
	// when nil.
	Egress func(ctx context.Context) (Egress, error)
	Logger *slog.Logger
}

// Backend is the native_smtp implementation of backend.Backend. Aliases
// need no provider call (the SMTP listener resolves them from the alias
// table at RCPT time), so the alias methods succeed without side effects.
type Backend struct {
	opts Options
	log  *slog.Logger
}

var _ backend.Backend = (*Backend)(nil)

// New builds the backend. Store is required.
func New(opts Options) (*Backend, error) {
	if opts.Store == nil {
		return nil, errors.New("native: store is required")
	}
	if opts.Prober == nil {
		opts.Prober = dns.Default()
	}
	if opts.Egress == nil {
		opts.Egress = SettingsEgress(opts.Store)
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	return &Backend{opts: opts, log: opts.Logger}, nil
}

// SettingsEgress reads egress_mode, relay_host and relay_spf_include from
// the setting table. Missing keys yield mode "none".
func SettingsEgress(st *store.Store) func(ctx context.Context) (Egress, error) {
	return func(ctx context.Context) (Egress, error) {
		vals, err := readSettings(ctx, st.DB, model.SettingEgressMode, model.SettingRelayHost, SettingRelaySPFInclude)
		if err != nil {
			return Egress{}, err
		}
		e := Egress{Mode: vals[model.SettingEgressMode], RelayHost: vals[model.SettingRelayHost]}
		if e.Mode == "" {
			e.Mode = dns.EgressNone
		}
		e.RelayInclude, _ = dns.RelayInclude(e.RelayHost, vals[SettingRelaySPFInclude])
		return e, nil
	}
}

// readSettings is a private helper over the setting table; settings_q.go
// belongs to the vault and identity step.
func readSettings(ctx context.Context, q store.Querier, keys ...string) (map[string]string, error) {
	out := map[string]string{}
	for _, k := range keys {
		var v string
		err := q.QueryRowContext(ctx, `SELECT value FROM setting WHERE key = ?`, k).Scan(&v)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return nil, fmt.Errorf("native: read setting %s: %w", k, err)
		}
		out[k] = v
	}
	return out, nil
}

// Caps: everything, unlimited.
func (b *Backend) Caps() backend.Caps {
	return backend.Caps{Inbox: true, ReverseAlias: true, Policy: true, CatchAll: true, MaxAliases: 0}
}

// CreateAlias needs no provider state; the address is routable as soon as
// the alias row exists.
func (b *Backend) CreateAlias(ctx context.Context, a *model.Alias, d *model.Destination) (string, error) {
	if a == nil {
		return "", errors.New("native: nil alias")
	}
	return "", nil
}

// UpdateAlias is a no-op: status, forward and destination live in the row.
func (b *Backend) UpdateAlias(ctx context.Context, a *model.Alias, d *model.Destination) error {
	return nil
}

// DeleteAlias is a no-op: the listener answers 550 for deleted aliases and
// the purge job inserts burned_address.
func (b *Backend) DeleteAlias(ctx context.Context, a *model.Alias, purge bool) error {
	return nil
}

// AddDestination has no provider side; the caller issues a code with
// Verifier.Issue and mails it.
func (b *Backend) AddDestination(ctx context.Context, d *model.Destination) (string, error) {
	return "", nil
}

// DestinationVerified reports veil's own proof.
func (b *Backend) DestinationVerified(ctx context.Context, d *model.Destination) (bool, error) {
	if d == nil {
		return false, errors.New("native: nil destination")
	}
	return d.VerifiedAt != 0, nil
}

// Spec builds the dns.Spec of a domain from the backend options and the
// current egress settings.
func (b *Backend) Spec(ctx context.Context, dom *model.Domain) (dns.Spec, error) {
	eg, err := b.opts.Egress(ctx)
	if err != nil {
		return dns.Spec{}, err
	}
	return dns.Spec{
		Name:         dom.Name,
		Backend:      model.BackendNativeSMTP,
		SMTPHostname: b.opts.SMTPHostname,
		ServerIP:     b.opts.ServerIP,
		Egress:       eg.Mode,
		RelayInclude: eg.RelayInclude,
		DKIMSelector: dom.DKIMSelector,
		DKIMPubTXT:   dom.DKIMPubTXT,
	}, nil
}

// Records returns the records the user must publish for dom.
func (b *Backend) Records(ctx context.Context, dom *model.Domain) ([]dns.Record, error) {
	spec, err := b.Spec(ctx, dom)
	if err != nil {
		return nil, err
	}
	return dns.Records(spec), nil
}

// DNSChecks runs mx, spf, dkim (when a key exists), dmarc and ptr. The
// result order matches section 6. Use dns.AllOK to derive dns_ok.
func (b *Backend) DNSChecks(ctx context.Context, dom *model.Domain) ([]backend.Check, error) {
	if dom == nil {
		return nil, errors.New("native: nil domain")
	}
	spec, err := b.Spec(ctx, dom)
	if err != nil {
		return nil, err
	}
	p := b.opts.Prober
	host := dns.Normalize(b.opts.SMTPHostname)
	var checks []backend.Check
	if host == "" {
		checks = append(checks, backend.Check{Name: dns.CheckMXName, Expected: "<smtp_hostname>", Found: "smtp_hostname is not configured",
			Help: "Set smtp_hostname (and smtp_listen) in the veil configuration, then re-check."})
	} else {
		checks = append(checks, dns.CheckMX(ctx, p, dom.Name, dns.MXWant{Hosts: []string{host}}))
	}
	checks = append(checks, dns.CheckSPF(ctx, p, dom.Name, dns.SPF(spec)))
	if dom.DKIMPubTXT != "" {
		checks = append(checks, dns.CheckDKIM(ctx, p, dom.DKIMSelector, dom.Name, dom.DKIMPubTXT))
	} else {
		checks = append(checks, backend.Check{Name: dns.CheckDKIMName, Expected: "a DKIM key", Found: "no key generated",
			Help: "Run veil dkim keygen " + dom.Name + " or re-create the domain to get a key, then publish it."})
	}
	checks = append(checks, dns.CheckDMARC(ctx, p, dom.Name))
	if host != "" {
		ptr := dns.CheckPTR(ctx, p, b.opts.ServerIP, host)
		if spec.Egress != dns.EgressDirect && !ptr.OK && ptr.Help != "" {
			ptr.Help = "Recommended: " + ptr.Help
		}
		checks = append(checks, ptr)
	}
	return checks, nil
}

// Required lists the checks that must pass for dns_ok: ptr joins only with
// direct egress.
func (b *Backend) Required(ctx context.Context) ([]string, error) {
	eg, err := b.opts.Egress(ctx)
	if err != nil {
		return nil, err
	}
	req := []string{dns.CheckMXName, dns.CheckSPFName, dns.CheckDKIMName, dns.CheckDMARCName}
	if eg.Mode == dns.EgressDirect {
		req = append(req, dns.CheckPTRName)
	}
	return req, nil
}

// Reconcile has no provider rules to compare; it reports the number of
// routable (non-deleted) aliases as managed.
func (b *Backend) Reconcile(ctx context.Context, dom *model.Domain) (backend.Report, error) {
	if dom == nil {
		return backend.Report{}, errors.New("native: nil domain")
	}
	aliases, err := store.AliasesForDomain(ctx, b.opts.Store.DB, dom.ID)
	if err != nil {
		return backend.Report{}, err
	}
	rep := backend.Report{Unmanaged: []backend.UnmanagedRule{}, Missing: []string{}}
	for _, a := range aliases {
		if a.Status != model.AliasDeleted {
			rep.Managed++
		}
	}
	return rep, nil
}

// PublicIP picks the first global unicast address of the host's interfaces,
// IPv4 preferred. It is a best effort default for Options.ServerIP on a
// VPS; behind NAT it returns "" and the PTR check resolves the MX host
// instead.
func PublicIP() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	var v6 string
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipn.IP
		if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
			continue
		}
		if ip.To4() != nil {
			return ip.String()
		}
		if v6 == "" {
			v6 = ip.String()
		}
	}
	return v6
}
