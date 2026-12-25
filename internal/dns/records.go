package dns

import (
	"fmt"
	"strings"

	"github.com/SwathiMystery/veil/internal/model"
)

// Check names used by the checklist of GET /v1/domains/{id}/dns.
const (
	CheckMXName         = "mx"
	CheckSPFName        = "spf"
	CheckDKIMName       = "dkim"
	CheckDMARCName      = "dmarc"
	CheckCFRouting      = "cf_routing"
	CheckCFCatchAll     = "cf_catch_all"
	CheckWorkerReach    = "worker_reachable"
	CheckPTRName        = "ptr"
	CloudflareMXSuffix  = ".mx.cloudflare.net"
	CloudflareSPF       = "_spf.mx.cloudflare.net"
	DefaultDKIMSelector = "veil1"
	NativeMXPref        = 10
)

// Egress modes as stored in the egress_mode setting; mirrored here so the
// package does not import egress.
const (
	EgressNone   = "none"
	EgressRelay  = "relay"
	EgressDirect = "direct"
)

// CloudflareMXHosts are the exchangers Cloudflare Email Routing publishes.
var CloudflareMXHosts = []string{"route1.mx.cloudflare.net", "route2.mx.cloudflare.net", "route3.mx.cloudflare.net"}

// Spec describes one domain for the record builders.
type Spec struct {
	// Name is the mail domain (lowercase, no trailing dot).
	Name string
	// Backend is one of model.BackendCloudflareRules, BackendCloudflareWorker,
	// BackendNativeSMTP.
	Backend string
	// SMTPHostname is the native MX host (smtp_hostname). Native only.
	SMTPHostname string
	// ServerIP is the public address used for ip4/ip6 SPF terms and the PTR
	// expectation with direct egress. Optional.
	ServerIP string
	// Egress is the egress_mode setting: none, relay or direct.
	Egress string
	// RelayInclude is the resolved SPF include of the relay (RelayInclude).
	RelayInclude string
	// DKIMSelector and DKIMPubTXT come from the domain row; empty when no
	// key exists yet.
	DKIMSelector string
	DKIMPubTXT   string
}

// Record is one DNS record the user must publish.
type Record struct {
	// Check is the checklist row this record belongs to (mx, spf, dkim,
	// dmarc, ptr).
	Check string `json:"check"`
	Type  string `json:"type"`
	// Name is the fully qualified owner name without the trailing dot.
	Name  string `json:"name"`
	Value string `json:"value"`
	// Priority is set for MX records.
	Priority int `json:"priority,omitempty"`
	// Required is false for recommended records (PTR).
	Required bool   `json:"required"`
	Help     string `json:"help"`
}

// DKIMName returns the owner name of a DKIM key record.
func DKIMName(selector, domain string) string {
	if selector == "" {
		selector = DefaultDKIMSelector
	}
	return selector + "._domainkey." + Normalize(domain)
}

// DMARCName returns the owner name of the DMARC record.
func DMARCName(domain string) string {
	return "_dmarc." + Normalize(domain)
}

// DMARC returns the policy record of section 7.4.
func DMARC(domain string) string {
	return "v=DMARC1; p=quarantine; rua=mailto:dmarc@" + Normalize(domain) + "; adkim=r; aspf=r"
}

// SPF builds the SPF record for a spec. Native domains use "mx" (direct) or
// the relay include with a hard fail; Cloudflare domains always carry the
// Cloudflare include with a soft fail and add the egress term when egress is
// configured.
func SPF(s Spec) string {
	var terms []string
	switch s.Backend {
	case model.BackendCloudflareRules, model.BackendCloudflareWorker:
		terms = append(terms, "include:"+CloudflareSPF)
		switch s.Egress {
		case EgressRelay:
			if s.RelayInclude != "" {
				terms = append(terms, "include:"+s.RelayInclude)
			}
		case EgressDirect:
			if t := ipTerm(s.ServerIP); t != "" {
				terms = append(terms, t)
			}
		}
		return "v=spf1 " + strings.Join(terms, " ") + " ~all"
	default:
		switch s.Egress {
		case EgressRelay:
			if s.RelayInclude != "" {
				terms = append(terms, "include:"+s.RelayInclude)
			}
			// The MX host also receives bounces addressed to b+ and may
			// send DSNs itself, so keep it authorized.
			terms = append(terms, "mx")
		default:
			terms = append(terms, "mx")
			if t := ipTerm(s.ServerIP); t != "" && s.Egress == EgressDirect {
				terms = append(terms, t)
			}
		}
		return "v=spf1 " + strings.Join(terms, " ") + " -all"
	}
}

func ipTerm(ip string) string {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return ""
	}
	if strings.Contains(ip, ":") {
		return "ip6:" + ip
	}
	return "ip4:" + ip
}

// Records returns the full record set a user must publish for the spec, in
// checklist order. Cloudflare domains get the three Cloudflare MX hosts;
// the checklist for those prefers the live list from the Cloudflare API
// when a token is available.
func Records(s Spec) []Record {
	name := Normalize(s.Name)
	var out []Record
	switch s.Backend {
	case model.BackendCloudflareRules, model.BackendCloudflareWorker:
		for i, h := range CloudflareMXHosts {
			out = append(out, Record{Check: CheckMXName, Type: "MX", Name: name, Value: h, Priority: (i + 1) * 10, Required: true,
				Help: "Cloudflare Email Routing adds these when you enable it in the dashboard."})
		}
		out = append(out, Record{Check: CheckSPFName, Type: "TXT", Name: name, Value: SPF(s), Required: true,
			Help: "One SPF record only. Cloudflare needs its include; the egress term lets replies and compose pass SPF."})
	default:
		host := Normalize(s.SMTPHostname)
		out = append(out, Record{Check: CheckMXName, Type: "MX", Name: name, Value: host, Priority: NativeMXPref, Required: true,
			Help: "Point the domain's mail at the host veil listens on (smtp_hostname)."})
		if s.ServerIP != "" {
			rtype := "A"
			if strings.Contains(s.ServerIP, ":") {
				rtype = "AAAA"
			}
			out = append(out, Record{Check: CheckMXName, Type: rtype, Name: host, Value: s.ServerIP, Required: true,
				Help: "The MX host must resolve to the server's public address."})
		}
		out = append(out, Record{Check: CheckSPFName, Type: "TXT", Name: name, Value: SPF(s), Required: true,
			Help: "One SPF record only. Lists who may send for the domain."})
	}
	if s.DKIMPubTXT != "" {
		out = append(out, Record{Check: CheckDKIMName, Type: "TXT", Name: DKIMName(s.DKIMSelector, name), Value: s.DKIMPubTXT, Required: true,
			Help: "Public half of the DKIM key veil signs outbound mail with."})
	}
	out = append(out, Record{Check: CheckDMARCName, Type: "TXT", Name: DMARCName(name), Value: DMARC(name), Required: true,
		Help: "Tells receivers to quarantine mail that fails SPF and DKIM alignment."})
	if s.Backend == model.BackendNativeSMTP && s.SMTPHostname != "" {
		val := Normalize(s.SMTPHostname)
		rec := Record{Check: CheckPTRName, Type: "PTR", Name: s.ServerIP, Value: val, Required: s.Egress == EgressDirect,
			Help: "Reverse DNS of the server address must equal the MX host. Set it at your hosting provider. Needed for direct egress."}
		if rec.Name == "" {
			rec.Name = fmt.Sprintf("<address of %s>", val)
		}
		out = append(out, rec)
	}
	return out
}
