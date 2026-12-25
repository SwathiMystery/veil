package vault

import (
	"net"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// SiteKey normalizes a hostname or URL to the key of the site index: the
// registrable domain (eTLD+1 from the public suffix list, private section
// included, so "foo.github.io" stays distinct from "bar.github.io"). Scheme,
// userinfo, port, path and a trailing dot are removed and the result is
// lowercase. Hosts without a registrable domain (localhost, IP addresses, a
// bare public suffix) are returned as the cleaned host. Empty input gives
// "". The identity service calls it for every stored site and for the host
// and top_host query parameters.
func SiteKey(site string) string {
	host := CleanHost(site)
	if host == "" {
		return ""
	}
	if net.ParseIP(host) != nil || !strings.Contains(host, ".") {
		return host
	}
	if e, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return e
	}
	return host
}

// SiteKeys maps SiteKey over sites, dropping empties and duplicates while
// keeping order.
func SiteKeys(sites []string) []string {
	out := make([]string, 0, len(sites))
	seen := map[string]bool{}
	for _, s := range sites {
		k := SiteKey(s)
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, k)
	}
	return out
}

// CleanHost lowercases s and strips scheme, userinfo, port, path, query and
// fragment so a pasted URL and a bare hostname agree. It is the "as
// entered" form the identity service stores in sites_enc.
func CleanHost(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	if strings.HasPrefix(s, "[") {
		if i := strings.IndexByte(s, ']'); i >= 0 {
			s = s[1:i]
		}
	} else if i := strings.IndexByte(s, ':'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSuffix(s, ".")
}
