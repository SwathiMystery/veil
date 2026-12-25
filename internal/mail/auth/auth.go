// Package mailauth wraps go-msgauth for the inbound pipeline: DKIM
// verification with a bounded budget and an in-process TXT cache, DMARC
// annotation, organizational alignment and the Authentication-Results header
// veil adds (section 7.6 step 2). The import path is internal/mail/auth; the
// package is named mailauth so it never collides with internal/auth.
package mailauth

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-message/textproto"
	"github.com/emersion/go-msgauth/authres"
	"github.com/emersion/go-msgauth/dkim"
	"github.com/emersion/go-msgauth/dmarc"
	"golang.org/x/net/publicsuffix"
)

// Defaults of section 7.6 step 2.
const (
	DefaultTimeout  = 10 * time.Second
	DefaultCacheTTL = 10 * time.Minute
	// MaxSignatures bounds the work a message can demand.
	MaxSignatures = 8
)

// LookupTXT is the resolver shape go-msgauth uses. Tests supply an in-process
// stub; production uses net.LookupTXT through the Verifier's context aware
// resolver.
type LookupTXT func(domain string) ([]string, error)

// Signature is the verdict on one DKIM-Signature header.
type Signature struct {
	Domain     string // d=
	Identifier string // i=
	Result     string // authres result value: pass, fail, permerror, temperror
	Err        error
	// HeaderKeys is the h= list: the header fields the signature covers. A
	// header outside this list can be added or changed without breaking the
	// signature, so callers that rely on a header's content check it here.
	HeaderKeys []string
}

// Covers reports whether the signature's h= list includes the header field
// name (case insensitive).
func (s Signature) Covers(name string) bool {
	for _, k := range s.HeaderKeys {
		if strings.EqualFold(k, name) {
			return true
		}
	}
	return false
}

// Result is the outcome of Verify for one message.
type Result struct {
	// FromDomain is the domain of the single From mailbox, "" when the
	// message has none or several.
	FromDomain string
	Signatures []Signature
	// DMARC is the annotation only: pass, fail, none (no record) or
	// temperror. It never authorizes anything.
	DMARC string
	// DMARCPolicy is the p= of the From domain's record when found.
	DMARCPolicy string
}

// Pass reports whether at least one signature verified.
func (r Result) Pass() bool {
	for _, s := range r.Signatures {
		if s.Result == authres.ResultPass {
			return true
		}
	}
	return false
}

// PassAligned reports whether a passing signature's d= is organizationally
// aligned (relaxed: same eTLD+1; strict: equal) with fromDomain. This is
// rule 4 of section 7.8.
func (r Result) PassAligned(fromDomain string, strict bool) bool {
	return r.PassAlignedCovering(fromDomain, strict)
}

// PassAlignedCovering is PassAligned with the extra requirement that the
// aligned passing signature covers every named header (its h= list). The
// reply authorization uses it so the To or Cc header that names the reverse
// alias is part of what the destination's provider signed, which defeats
// replaying a signed message to another reverse alias.
func (r Result) PassAlignedCovering(fromDomain string, strict bool, headers ...string) bool {
	if fromDomain == "" {
		return false
	}
	for _, s := range r.Signatures {
		if s.Result != authres.ResultPass || !Aligned(s.Domain, fromDomain, strict) {
			continue
		}
		covered := true
		for _, h := range headers {
			if !s.Covers(h) {
				covered = false
				break
			}
		}
		if covered {
			return true
		}
	}
	return false
}

// Summary renders the compact text stored in message.auth_results, for
// example "dkim=pass header.d=example.com; dmarc=pass".
func (r Result) Summary() string {
	var parts []string
	if len(r.Signatures) == 0 {
		parts = append(parts, "dkim=none")
	}
	for _, s := range r.Signatures {
		p := "dkim=" + s.Result
		if s.Domain != "" {
			p += " header.d=" + s.Domain
		}
		parts = append(parts, p)
	}
	if r.DMARC != "" {
		parts = append(parts, "dmarc="+r.DMARC)
	}
	return strings.Join(parts, "; ")
}

// Header renders the Authentication-Results value veil adds, with authservID
// (public_host) as the identifier.
func (r Result) Header(authservID string) string {
	var results []authres.Result
	if len(r.Signatures) == 0 {
		results = append(results, &authres.DKIMResult{Value: authres.ResultNone})
	}
	for _, s := range r.Signatures {
		results = append(results, &authres.DKIMResult{Value: authres.ResultValue(s.Result), Domain: s.Domain, Identifier: s.Identifier})
	}
	if r.DMARC != "" {
		results = append(results, &authres.DMARCResult{Value: authres.ResultValue(r.DMARC), From: r.FromDomain})
	}
	return authres.Format(authservID, results)
}

// MaxCacheEntries bounds the TXT cache. Keys are chosen by senders (every
// distinct selector and domain seen), so past this size expired entries are
// swept on insert and, if still full, the oldest entries are dropped.
const MaxCacheEntries = 2048

// Verifier runs DKIM and DMARC lookups with a budget and a cache. The zero
// value uses net.LookupTXT, DefaultTimeout and DefaultCacheTTL.
type Verifier struct {
	// LookupTXT overrides the resolver (tests). nil means the system
	// resolver with Timeout applied per lookup.
	LookupTXT LookupTXT
	Timeout   time.Duration
	CacheTTL  time.Duration
	// Now is for tests; nil means time.Now.
	Now func() time.Time

	mu    sync.Mutex
	cache map[string]cacheEntry
}

type cacheEntry struct {
	txt []string
	err error
	exp time.Time
}

// NewVerifier returns a Verifier using lookup (nil for the system resolver).
func NewVerifier(lookup LookupTXT) *Verifier {
	return &Verifier{LookupTXT: lookup}
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

func (v *Verifier) timeout() time.Duration {
	if v.Timeout > 0 {
		return v.Timeout
	}
	return DefaultTimeout
}

func (v *Verifier) ttl() time.Duration {
	if v.CacheTTL > 0 {
		return v.CacheTTL
	}
	return DefaultCacheTTL
}

// lookup is the cached, budgeted TXT lookup handed to go-msgauth.
func (v *Verifier) lookup(ctx context.Context) LookupTXT {
	return func(domain string) ([]string, error) {
		key := strings.ToLower(strings.TrimSuffix(domain, "."))
		now := v.now()
		v.mu.Lock()
		if v.cache == nil {
			v.cache = map[string]cacheEntry{}
		}
		if e, ok := v.cache[key]; ok && now.Before(e.exp) {
			v.mu.Unlock()
			return e.txt, e.err
		}
		v.mu.Unlock()

		var txt []string
		var err error
		if v.LookupTXT != nil {
			txt, err = v.LookupTXT(domain)
		} else {
			lctx, cancel := context.WithTimeout(ctx, v.timeout())
			txt, err = net.DefaultResolver.LookupTXT(lctx, domain)
			cancel()
		}
		// Cache positive answers and definite not-found; never cache
		// temporary failures.
		var dnsErr *net.DNSError
		if err == nil || (errors.As(err, &dnsErr) && dnsErr.IsNotFound) {
			v.mu.Lock()
			if len(v.cache) >= MaxCacheEntries {
				v.evictLocked(now)
			}
			v.cache[key] = cacheEntry{txt: txt, err: err, exp: now.Add(v.ttl())}
			v.mu.Unlock()
		}
		return txt, err
	}
}

// evictLocked drops expired entries and, when the cache is still at the
// cap, the entries that expire soonest until it is a quarter below the cap.
// The caller holds v.mu.
func (v *Verifier) evictLocked(now time.Time) {
	for k, e := range v.cache {
		if !now.Before(e.exp) {
			delete(v.cache, k)
		}
	}
	target := MaxCacheEntries - MaxCacheEntries/4
	for len(v.cache) > target {
		// Drop the soonest to expire; the map is small enough that a
		// linear scan per removal is cheaper than keeping an index.
		var oldestKey string
		var oldest time.Time
		first := true
		for k, e := range v.cache {
			if first || e.exp.Before(oldest) {
				oldestKey, oldest, first = k, e.exp, false
			}
		}
		delete(v.cache, oldestKey)
	}
}

// CacheLen reports the number of cached TXT answers (tests and the doctor).
func (v *Verifier) CacheLen() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.cache)
}

// Verify checks every DKIM-Signature of raw and annotates DMARC for the
// From domain. It never returns an error: an unparseable message yields a
// Result with no signatures (dkim=none) so the pipeline keeps going.
func (v *Verifier) Verify(ctx context.Context, raw []byte) Result {
	ctx, cancel := context.WithTimeout(ctx, v.timeout())
	defer cancel()
	res := Result{FromDomain: fromDomain(raw)}
	lookup := v.lookup(ctx)

	type out struct {
		vs  []*dkim.Verification
		err error
	}
	ch := make(chan out, 1)
	go func() {
		vs, err := dkim.VerifyWithOptions(bytes.NewReader(raw), &dkim.VerifyOptions{LookupTXT: lookup, MaxVerifications: MaxSignatures})
		ch <- out{vs, err}
	}()
	select {
	case o := <-ch:
		for _, ver := range o.vs {
			res.Signatures = append(res.Signatures, toSignature(ver))
		}
	case <-ctx.Done():
		res.Signatures = append(res.Signatures, Signature{Result: authres.ResultTempError, Err: ctx.Err()})
	}

	if res.FromDomain != "" {
		res.DMARC, res.DMARCPolicy = v.dmarc(ctx, res, lookup)
	}
	return res
}

func toSignature(ver *dkim.Verification) Signature {
	s := Signature{Domain: ver.Domain, Identifier: ver.Identifier, Err: ver.Err, HeaderKeys: ver.HeaderKeys}
	switch {
	case ver.Err == nil:
		s.Result = authres.ResultPass
	case dkim.IsTempFail(ver.Err):
		s.Result = authres.ResultTempError
	case dkim.IsPermFail(ver.Err):
		s.Result = authres.ResultPermError
	default:
		s.Result = authres.ResultFail
	}
	return s
}

// dmarc annotates: pass when an aligned DKIM pass exists under the record's
// adkim mode, fail when a record exists and none does, none without a
// record, temperror on lookup trouble.
func (v *Verifier) dmarc(ctx context.Context, res Result, lookup LookupTXT) (string, string) {
	org := OrgDomain(res.FromDomain)
	rec, err := dmarc.LookupWithOptions(res.FromDomain, &dmarc.LookupOptions{LookupTXT: lookup})
	if errors.Is(err, dmarc.ErrNoPolicy) && org != res.FromDomain {
		rec, err = dmarc.LookupWithOptions(org, &dmarc.LookupOptions{LookupTXT: lookup})
	}
	if err != nil {
		if errors.Is(err, dmarc.ErrNoPolicy) {
			return "none", ""
		}
		if ctx.Err() != nil || dmarc.IsTempFail(err) {
			return authres.ResultTempError, ""
		}
		return authres.ResultPermError, ""
	}
	strict := rec.DKIMAlignment == dmarc.AlignmentStrict
	if res.PassAligned(res.FromDomain, strict) {
		return authres.ResultPass, string(rec.Policy)
	}
	return authres.ResultFail, string(rec.Policy)
}

// OrgDomain returns the organizational domain (publicsuffix eTLD+1) of a
// host, or the host itself when it has no registrable parent.
func OrgDomain(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if org, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return org
	}
	return host
}

// Aligned reports DMARC style identifier alignment between a signing domain
// and the From domain: strict requires equality, relaxed requires the same
// organizational domain.
func Aligned(sigDomain, fromDomain string, strict bool) bool {
	sigDomain = strings.ToLower(strings.TrimSuffix(sigDomain, "."))
	fromDomain = strings.ToLower(strings.TrimSuffix(fromDomain, "."))
	if sigDomain == "" || fromDomain == "" {
		return false
	}
	if sigDomain == fromDomain {
		return true
	}
	if strict {
		return false
	}
	return OrgDomain(sigDomain) == OrgDomain(fromDomain)
}

// fromDomain extracts the domain of the single From mailbox from raw, "" for
// zero or several mailboxes or an unparseable header.
func fromDomain(raw []byte) string {
	h, err := readHeader(raw)
	if err != nil {
		return ""
	}
	addrs := h.Values("From")
	if len(addrs) != 1 {
		return ""
	}
	list, err := parseAddressList(addrs[0])
	if err != nil || len(list) != 1 {
		return ""
	}
	i := strings.LastIndexByte(list[0], '@')
	if i < 0 {
		return ""
	}
	return strings.ToLower(list[0][i+1:])
}

// StripOurs deletes every Authentication-Results header whose authserv-id
// equals one of ids (case insensitive). A header that fails to parse is
// also removed when its first token equals one of ids, so a forged copy
// cannot survive by being malformed.
func StripOurs(h *textproto.Header, ids ...string) int {
	match := func(id string) bool {
		id = strings.ToLower(strings.TrimSpace(id))
		for _, want := range ids {
			if want != "" && id == strings.ToLower(want) {
				return true
			}
		}
		return false
	}
	n := 0
	fields := h.FieldsByKey("Authentication-Results")
	for fields.Next() {
		v := fields.Value()
		id, _, err := authres.Parse(v)
		if err != nil {
			id = v
			if i := strings.IndexAny(v, "; ("); i >= 0 {
				id = v[:i]
			}
		}
		if match(id) {
			fields.Del()
			n++
		}
	}
	return n
}
