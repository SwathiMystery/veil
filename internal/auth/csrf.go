package auth

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/SwathiMystery/veil/internal/config"
	"github.com/SwathiMystery/veil/internal/model"
)

// CSRF rules of section 4.5 for cookie authenticated mutations.
const (
	// RequestHeader must be "1" on every cookie authenticated request whose
	// method is not GET, HEAD or OPTIONS.
	RequestHeader = "X-Veil-Request"
)

// CSP is the Content-Security-Policy of section 4.5 for every response
// except the /view routes, which set their own.
const CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self'; frame-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// HSTS is the Strict-Transport-Security value sent when TLS terminates here.
const HSTS = "max-age=31536000"

// SetSecurityHeaders writes the section 4.5 headers on h. hsts adds
// Strict-Transport-Security. No Access-Control header is ever set.
func SetSecurityHeaders(h http.Header, hsts bool) {
	h.Set("Content-Security-Policy", CSP)
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	if hsts {
		h.Set("Strict-Transport-Security", HSTS)
	}
}

// SafeMethod reports whether m is GET, HEAD or OPTIONS.
func SafeMethod(m string) bool {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return false
}

// CheckCSRF applies the triple check to a cookie authenticated request: safe
// methods pass; otherwise X-Veil-Request must be "1", Sec-Fetch-Site must be
// absent, same-origin or none, and Origin, when present, must equal the
// expected origin (public_url, or the request host when unset). Failure is
// model.ErrCSRF (403 csrf).
func (s *Service) CheckCSRF(r *http.Request) error {
	return CheckCSRF(r, s.cfg)
}

// CheckCSRF is the standalone form of Service.CheckCSRF.
func CheckCSRF(r *http.Request, cfg config.Config) error {
	if SafeMethod(r.Method) {
		return nil
	}
	if r.Header.Get(RequestHeader) != "1" {
		return model.ErrCSRF
	}
	switch strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))) {
	case "", "same-origin", "none":
	default:
		return model.ErrCSRF
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		if !sameOrigin(origin, ExpectedOrigin(r, cfg)) {
			return model.ErrCSRF
		}
	}
	return nil
}

// ExpectedOrigin returns the origin cookie requests must come from: the
// origin of public_url when set, otherwise the request's own origin.
func ExpectedOrigin(r *http.Request, cfg config.Config) string {
	if cfg.PublicURL != "" {
		if u, err := url.Parse(cfg.PublicURL); err == nil && u.Scheme != "" && u.Host != "" {
			return strings.ToLower(u.Scheme + "://" + u.Host)
		}
	}
	return RequestOrigin(r, cfg)
}

// RequestOrigin derives scheme://host from the request: https when TLS
// terminated here or, with trust_proxy, when X-Forwarded-Proto says so.
func RequestOrigin(r *http.Request, cfg config.Config) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	} else if cfg.TrustProxy {
		if p := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))); p == "https" {
			scheme = "https"
		}
	}
	host := r.Host
	if cfg.TrustProxy {
		if fh := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); fh != "" {
			host = fh
		}
	}
	return strings.ToLower(scheme + "://" + host)
}

// sameOrigin compares two origins after lowercasing and dropping default
// ports.
func sameOrigin(a, b string) bool {
	return normalizeOrigin(a) == normalizeOrigin(b)
}

func normalizeOrigin(o string) string {
	o = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(o), "/"))
	u, err := url.Parse(o)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return o
	}
	host := u.Host
	switch {
	case u.Scheme == "https" && strings.HasSuffix(host, ":443"):
		host = strings.TrimSuffix(host, ":443")
	case u.Scheme == "http" && strings.HasSuffix(host, ":80"):
		host = strings.TrimSuffix(host, ":80")
	}
	return u.Scheme + "://" + host
}
