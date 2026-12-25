package dns

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/SwathiMystery/veil/internal/backend"
)

// MXWant describes the acceptable exchangers: an exact host list, a host
// suffix, or both. Every published exchanger must match one of them.
type MXWant struct {
	Hosts  []string
	Suffix string
}

func (w MXWant) matches(host string) bool {
	host = Normalize(host)
	for _, h := range w.Hosts {
		if Normalize(h) == host {
			return true
		}
	}
	if w.Suffix != "" && strings.HasSuffix(host, Normalize(w.Suffix)) {
		return true
	}
	return false
}

func (w MXWant) String() string {
	if len(w.Hosts) > 0 {
		hs := make([]string, len(w.Hosts))
		for i, h := range w.Hosts {
			hs[i] = Normalize(h)
		}
		return strings.Join(hs, ", ")
	}
	return "*" + w.Suffix
}

// lookupFailed renders a resolver error as a failed check.
func lookupFailed(name, expected string, err error) backend.Check {
	return backend.Check{Name: name, Expected: expected, Found: "lookup failed: " + err.Error(), OK: false,
		Help: "The DNS lookup itself failed. Check the server's resolver and try again."}
}

// CheckMX verifies that domain publishes at least one exchanger and that
// every exchanger matches want.
func CheckMX(ctx context.Context, p *Prober, domain string, want MXWant) backend.Check {
	c := backend.Check{Name: CheckMXName, Expected: want.String(),
		Help: "Add an MX record for the domain pointing at the expected host and remove any other exchanger."}
	recs, err := p.MX(ctx, domain)
	if err != nil {
		return lookupFailed(c.Name, c.Expected, err)
	}
	if len(recs) == 0 {
		c.Found = "none"
		return c
	}
	parts := make([]string, len(recs))
	ok := true
	for i, r := range recs {
		parts[i] = fmt.Sprintf("%d %s", r.Pref, r.Host)
		if !want.matches(r.Host) {
			ok = false
		}
	}
	c.Found = strings.Join(parts, ", ")
	c.OK = ok
	if ok {
		c.Help = ""
	}
	return c
}

// SPFRecords returns the TXT records of a name that start with "v=spf1".
func SPFRecords(txts []string) []string {
	var out []string
	for _, t := range txts {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
			out = append(out, strings.TrimSpace(t))
		}
	}
	return out
}

// SPFTerms splits an SPF record into lowercase mechanisms without the
// version tag.
func SPFTerms(record string) []string {
	fields := strings.Fields(strings.ToLower(record))
	var out []string
	for _, f := range fields {
		if f == "v=spf1" {
			continue
		}
		out = append(out, f)
	}
	return out
}

// SPFCovers reports whether published contains every mechanism of expected
// except the final all qualifier, and ends with -all or ~all.
func SPFCovers(published, expected string) bool {
	have := map[string]bool{}
	var last string
	for _, t := range SPFTerms(published) {
		have[t] = true
		last = t
	}
	if last != "-all" && last != "~all" {
		return false
	}
	for _, t := range SPFTerms(expected) {
		if strings.HasSuffix(t, "all") {
			continue
		}
		if !have[t] {
			return false
		}
	}
	return true
}

// CheckSPF verifies that domain publishes exactly one SPF record covering
// every mechanism of expected.
func CheckSPF(ctx context.Context, p *Prober, domain, expected string) backend.Check {
	c := backend.Check{Name: CheckSPFName, Expected: expected,
		Help: "Publish one TXT record at the domain apex with the expected mechanisms. Merge it with any existing SPF record; two SPF records are invalid."}
	txts, err := p.TXT(ctx, domain)
	if err != nil {
		return lookupFailed(c.Name, c.Expected, err)
	}
	spf := SPFRecords(txts)
	switch len(spf) {
	case 0:
		c.Found = "none"
		return c
	case 1:
		c.Found = spf[0]
		c.OK = SPFCovers(spf[0], expected)
	default:
		c.Found = strings.Join(spf, " | ")
		c.Help = "More than one SPF record is published. Receivers treat that as a permanent error. Keep exactly one."
	}
	if c.OK {
		c.Help = ""
	}
	return c
}

// ParseTags parses a "k=v; k2=v2" tag list (DKIM, DMARC). Keys are
// lowercased; values keep their case with whitespace trimmed.
func ParseTags(record string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(record, ";") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		if k == "" {
			continue
		}
		out[k] = strings.TrimSpace(v)
	}
	return out
}

// dkimKey returns the key material of a DKIM TXT value with whitespace
// removed from p so folded records compare equal.
func dkimKey(record string) (k, p string) {
	tags := ParseTags(record)
	k = strings.ToLower(tags["k"])
	if k == "" {
		k = "rsa"
	}
	p = strings.Join(strings.Fields(tags["p"]), "")
	return k, p
}

// CheckDKIM verifies that selector._domainkey.domain publishes the expected
// public key.
func CheckDKIM(ctx context.Context, p *Prober, selector, domain, expectedTXT string) backend.Check {
	name := DKIMName(selector, domain)
	c := backend.Check{Name: CheckDKIMName, Expected: expectedTXT,
		Help: "Publish the DKIM public key as a TXT record at " + name + ". Some providers split long values into several quoted strings; that is fine."}
	txts, err := p.TXT(ctx, name)
	if err != nil {
		return lookupFailed(c.Name, c.Expected, err)
	}
	wantK, wantP := dkimKey(expectedTXT)
	for _, t := range txts {
		gotK, gotP := dkimKey(t)
		if gotP == "" {
			continue
		}
		c.Found = t
		if gotK == wantK && gotP == wantP {
			c.OK = true
			c.Help = ""
			return c
		}
	}
	if c.Found == "" {
		c.Found = "none"
	} else {
		c.Help = "A DKIM record exists at " + name + " but its key differs from the one veil holds. Replace the value."
	}
	return c
}

// CheckDMARC verifies that _dmarc.domain publishes a DMARC policy. Any
// valid policy passes; the expected value is veil's recommendation.
func CheckDMARC(ctx context.Context, p *Prober, domain string) backend.Check {
	name := DMARCName(domain)
	c := backend.Check{Name: CheckDMARCName, Expected: DMARC(domain),
		Help: "Publish a TXT record at " + name + ". Without DMARC, large receivers may reject or spam-folder mail from the domain."}
	txts, err := p.TXT(ctx, name)
	if err != nil {
		return lookupFailed(c.Name, c.Expected, err)
	}
	for _, t := range txts {
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=dmarc1") {
			continue
		}
		c.Found = strings.TrimSpace(t)
		tags := ParseTags(t)
		switch strings.ToLower(tags["p"]) {
		case "none", "quarantine", "reject":
			c.OK = true
			c.Help = ""
		default:
			c.Help = "The DMARC record has no valid p= tag (none, quarantine or reject)."
		}
		return c
	}
	c.Found = "none"
	return c
}

// CheckPTR verifies the reverse name of the server address. When ip is
// empty the address is resolved from hostname first (forward confirmed
// reverse DNS). A PTR equal to hostname passes.
func CheckPTR(ctx context.Context, p *Prober, ip, hostname string) backend.Check {
	hostname = Normalize(hostname)
	c := backend.Check{Name: CheckPTRName, Expected: hostname,
		Help: "Set the reverse DNS (PTR) of the server address to the MX host at your hosting provider. Recommended; required for direct egress."}
	if ip == "" {
		ips, err := p.IPs(ctx, hostname)
		if err != nil {
			return lookupFailed(c.Name, c.Expected, err)
		}
		if len(ips) == 0 {
			c.Found = "host " + hostname + " does not resolve"
			return c
		}
		// Prefer IPv4 for the reverse check; most providers only set PTR there.
		sort.SliceStable(ips, func(i, j int) bool { return ips[i].To4() != nil && ips[j].To4() == nil })
		ip = ips[0].String()
	}
	if net.ParseIP(ip) == nil {
		c.Found = "invalid address " + ip
		return c
	}
	names, err := p.PTR(ctx, ip)
	if err != nil {
		return lookupFailed(c.Name, c.Expected, err)
	}
	if len(names) == 0 {
		c.Found = "none for " + ip
		return c
	}
	c.Found = strings.Join(names, ", ") + " (" + ip + ")"
	for _, n := range names {
		if n == hostname {
			c.OK = true
			c.Help = ""
			break
		}
	}
	return c
}

// AllOK reports whether every required check passed. PTR is advisory
// unless required is set for it; pass the names of checks that must pass
// in required, or nil to require everything except ptr.
func AllOK(checks []backend.Check, required []string) bool {
	req := map[string]bool{}
	for _, r := range required {
		req[r] = true
	}
	for _, c := range checks {
		if len(required) == 0 {
			if c.Name == CheckPTRName {
				continue
			}
		} else if !req[c.Name] {
			continue
		}
		if !c.OK {
			return false
		}
	}
	return true
}
