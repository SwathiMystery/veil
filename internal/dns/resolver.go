// Package dns holds the DNS side of docs/SPEC.md section 7.4: a probing
// resolver with timeouts and a small cache, the record set builders for
// every domain mode (MX, SPF including the relay include table, DKIM, DMARC,
// PTR expectation) and the checks that compare published records with the
// expectation. It uses net.Resolver only; nothing here speaks to a provider
// API.
package dns

import (
	"context"
	"errors"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// Resolver is the subset of *net.Resolver the probes use. A stub implements
// it in tests (see Stub).
type Resolver interface {
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

var _ Resolver = (*net.Resolver)(nil)

// Defaults for the prober.
const (
	DefaultTimeout = 5 * time.Second
	DefaultTTL     = 5 * time.Minute
)

// MX is one mail exchanger, host without the trailing dot, lowercase.
type MX struct {
	Host string
	Pref uint16
}

// Prober runs lookups with a per-call timeout and caches answers (including
// "no such record") for TTL. It is safe for concurrent use.
type Prober struct {
	r       Resolver
	timeout time.Duration
	ttl     time.Duration
	now     func() time.Time

	mu    sync.Mutex
	cache map[string]entry
}

type entry struct {
	val     any
	expires time.Time
}

// NewProber wraps r. Zero timeout or ttl pick the defaults; a negative ttl
// disables the cache.
func NewProber(r Resolver, timeout, ttl time.Duration) *Prober {
	if r == nil {
		r = net.DefaultResolver
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if ttl == 0 {
		ttl = DefaultTTL
	}
	return &Prober{r: r, timeout: timeout, ttl: ttl, now: time.Now, cache: map[string]entry{}}
}

// Default returns a prober on the system resolver with the default timeout
// and cache TTL.
func Default() *Prober {
	return NewProber(net.DefaultResolver, DefaultTimeout, DefaultTTL)
}

// Flush drops every cached answer (the "Re-check" button).
func (p *Prober) Flush() {
	p.mu.Lock()
	p.cache = map[string]entry{}
	p.mu.Unlock()
}

func (p *Prober) get(key string) (any, bool) {
	if p.ttl < 0 {
		return nil, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.cache[key]
	if !ok || p.now().After(e.expires) {
		delete(p.cache, key)
		return nil, false
	}
	return e.val, true
}

func (p *Prober) put(key string, v any) {
	if p.ttl < 0 {
		return
	}
	p.mu.Lock()
	p.cache[key] = entry{val: v, expires: p.now().Add(p.ttl)}
	p.mu.Unlock()
}

// notFound reports a negative answer (NXDOMAIN or no records of the type),
// which is a valid cached result rather than a failure.
func notFound(err error) bool {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return dnsErr.IsNotFound
	}
	return false
}

// Normalize lowercases a DNS name and strips the trailing dot.
func Normalize(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

// MX returns the mail exchangers of name sorted by preference then host.
// A missing record yields an empty slice and no error.
func (p *Prober) MX(ctx context.Context, name string) ([]MX, error) {
	name = Normalize(name)
	key := "mx:" + name
	if v, ok := p.get(key); ok {
		return v.([]MX), nil
	}
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	recs, err := p.r.LookupMX(ctx, name)
	if err != nil && !notFound(err) {
		return nil, err
	}
	out := make([]MX, 0, len(recs))
	for _, r := range recs {
		if r == nil {
			continue
		}
		out = append(out, MX{Host: Normalize(r.Host), Pref: r.Pref})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Pref != out[j].Pref {
			return out[i].Pref < out[j].Pref
		}
		return out[i].Host < out[j].Host
	})
	p.put(key, out)
	return out, nil
}

// TXT returns the TXT records of name (each record already joined from its
// character strings by the resolver). A missing record yields an empty
// slice and no error.
func (p *Prober) TXT(ctx context.Context, name string) ([]string, error) {
	name = Normalize(name)
	key := "txt:" + name
	if v, ok := p.get(key); ok {
		return v.([]string), nil
	}
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	recs, err := p.r.LookupTXT(ctx, name)
	if err != nil && !notFound(err) {
		return nil, err
	}
	out := append([]string(nil), recs...)
	p.put(key, out)
	return out, nil
}

// PTR returns the reverse names of ip, normalized. A missing record yields
// an empty slice and no error.
func (p *Prober) PTR(ctx context.Context, ip string) ([]string, error) {
	ip = strings.TrimSpace(ip)
	key := "ptr:" + ip
	if v, ok := p.get(key); ok {
		return v.([]string), nil
	}
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	names, err := p.r.LookupAddr(ctx, ip)
	if err != nil && !notFound(err) {
		return nil, err
	}
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, Normalize(n))
	}
	sort.Strings(out)
	p.put(key, out)
	return out, nil
}

// IPs returns the A and AAAA addresses of host. A missing record yields an
// empty slice and no error.
func (p *Prober) IPs(ctx context.Context, host string) ([]net.IP, error) {
	host = Normalize(host)
	key := "ip:" + host
	if v, ok := p.get(key); ok {
		return v.([]net.IP), nil
	}
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	addrs, err := p.r.LookupIPAddr(ctx, host)
	if err != nil && !notFound(err) {
		return nil, err
	}
	out := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.IP)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	p.put(key, out)
	return out, nil
}
