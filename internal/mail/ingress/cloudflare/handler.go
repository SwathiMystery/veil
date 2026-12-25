// Package cloudflare is the HTTP ingress of docs/SPEC.md section 7.3 for the
// Email Worker in deploy/cloudflare/worker.js. The worker POSTs the raw
// message to /ingress/cloudflare with four headers:
//
//	x-veil-ts    unix seconds when the worker ran
//	x-veil-from  envelope MAIL FROM as Cloudflare saw it
//	x-veil-to    envelope RCPT TO (the alias, reverse alias or bounce address)
//	x-veil-sig   hex HMAC-SHA256(worker_secret, ts + "\n" + from + "\n" + to + "\n" + sha256hex(body))
//
// The handler looks up the worker secret of the recipient's domain, checks
// the signature in constant time, requires |now - ts| <= 300 s, dedupes on
// sha256(body) for 24 h and then runs the shared mail.Pipeline with
// Source "cloudflare".
//
// Responses: 200 accepted, held, discarded or duplicate; 550 unknown or
// deleted recipient; 429 per alias limit (Retry-After set); 500 storage
// failure; 401 bad or stale signature or unknown domain; 400 malformed
// headers; 413 body over 25 MiB; 405 non POST.
//
// Wiring (hooks handler step): mount the Handler at POST /ingress/cloudflare
// outside the cookie and CSRF middleware. Secrets come from an adapter over
// the domain store and vault.DecS("domain", id, "worker_secret_senc").
package cloudflare

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/SwathiMystery/veil/internal/alias"
	"github.com/SwathiMystery/veil/internal/mail"
)

// Defaults from sections 2 (A12) and 7.3.
const (
	DefaultWindow    = 300 * time.Second
	DefaultDedupeTTL = 24 * time.Hour
	DefaultMaxBytes  = mail.MaxMessageBytes

	// Header names, lowercase as the worker sends them.
	HeaderTS   = "X-Veil-Ts"
	HeaderFrom = "X-Veil-From"
	HeaderTo   = "X-Veil-To"
	HeaderSig  = "X-Veil-Sig"
)

// ErrUnknownDomain is returned by a SecretLookup when the domain is not a
// cloudflare_worker domain of this instance.
var ErrUnknownDomain = errors.New("ingress/cloudflare: unknown domain")

// SecretLookup returns the plaintext worker secret for a domain name (lowercase,
// IDNA ASCII). It returns ErrUnknownDomain (possibly wrapped) when the domain
// is not configured for worker mode. Implemented by the hooks handler step
// over the domain store and the vault.
type SecretLookup interface {
	WorkerSecret(ctx context.Context, domain string) ([]byte, error)
}

// SecretFunc adapts a function to SecretLookup.
type SecretFunc func(ctx context.Context, domain string) ([]byte, error)

// WorkerSecret calls f.
func (f SecretFunc) WorkerSecret(ctx context.Context, domain string) ([]byte, error) {
	return f(ctx, domain)
}

// Options configure the handler. Secrets and Pipeline are required.
type Options struct {
	Secrets  SecretLookup
	Pipeline mail.Pipeline
	// Dedupe defaults to an in memory table. Use NewStoreDedupe for the
	// persistent ingress_dedupe table.
	Dedupe Deduper
	Logger *slog.Logger
	// Window is the allowed |now - ts|. Default 300 s.
	Window time.Duration
	// DedupeTTL is how long a body hash is remembered. Default 24 h.
	DedupeTTL time.Duration
	// MaxBytes caps the request body. Default 25 MiB.
	MaxBytes int64
	// Now is the clock; tests override it.
	Now func() time.Time
}

// Handler serves POST /ingress/cloudflare.
type Handler struct {
	opts Options
	log  *slog.Logger
}

// New validates the options and returns the handler.
func New(opts Options) (*Handler, error) {
	if opts.Secrets == nil {
		return nil, errors.New("ingress/cloudflare: Secrets is required")
	}
	if opts.Pipeline == nil {
		return nil, errors.New("ingress/cloudflare: Pipeline is required")
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Window <= 0 {
		opts.Window = DefaultWindow
	}
	if opts.DedupeTTL <= 0 {
		opts.DedupeTTL = DefaultDedupeTTL
	}
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = DefaultMaxBytes
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Dedupe == nil {
		opts.Dedupe = NewMemoryDedupe()
	}
	return &Handler{opts: opts, log: opts.Logger.With("component", "ingress/cloudflare")}, nil
}

// Request is the parsed and verified worker request.
type Request struct {
	TS       int64
	From     string // normalized envelope from, "" for a bounce
	To       string // normalized recipient
	Domain   string // domain part of To
	Raw      []byte
	BodyHash [32]byte
}

// ServeHTTP implements the ingress. See the package comment for the codes.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		plain(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	ctx := r.Context()

	req, status, msg := h.parse(ctx, w, r)
	if status != 0 {
		plain(w, status, msg)
		return
	}

	// Dedupe before the pipeline so a worker retry after a slow 200 does not
	// store the message twice.
	dup, err := h.opts.Dedupe.Seen(ctx, req.BodyHash[:], h.opts.Now(), h.opts.DedupeTTL)
	if err != nil {
		h.log.Error("dedupe failed", "err", err)
		plain(w, http.StatusInternalServerError, "internal error")
		return
	}
	if dup {
		h.log.Info("duplicate ignored", "to", req.To, "hash", hex.EncodeToString(req.BodyHash[:8]))
		plain(w, http.StatusOK, "duplicate")
		return
	}

	target, dec, text := h.opts.Pipeline.ResolveRecipient(ctx, req.To)
	switch dec {
	case mail.Reject550:
		h.log.Info("recipient rejected", "to", req.To, "reason", text)
		h.forget(ctx, req)
		plain(w, 550, orDefault(text, "No such address"))
		return
	case mail.TempFail451:
		h.log.Info("recipient deferred", "to", req.To, "reason", text)
		h.forget(ctx, req)
		w.Header().Set("Retry-After", "60")
		plain(w, http.StatusTooManyRequests, orDefault(text, "Rate limit, try later"))
		return
	}

	in := mail.Inbound{
		Source:       "cloudflare",
		RemoteIP:     remoteIP(r),
		EnvelopeFrom: req.From,
		EnvelopeTo:   req.To,
		Raw:          req.Raw,
		ReceivedAt:   h.opts.Now(),
		Target:       &target,
	}
	dec, text, err = h.opts.Pipeline.Handle(ctx, in)
	switch {
	case err != nil || dec == mail.TempFail451:
		h.log.Error("pipeline failed", "to", req.To, "err", err, "reason", text)
		h.forget(ctx, req)
		plain(w, http.StatusInternalServerError, "storage failure")
	case dec == mail.Reject550:
		h.log.Info("message rejected", "to", req.To, "reason", text)
		plain(w, 550, orDefault(text, "Message refused"))
	default:
		h.log.Info("message accepted", "to", req.To, "bytes", len(req.Raw))
		plain(w, http.StatusOK, "accepted")
	}
}

// forget drops the dedupe entry after a non 200 so a later retry of the same
// bytes (after the alias exists or the limit clears) is processed.
func (h *Handler) forget(ctx context.Context, req *Request) {
	if f, ok := h.opts.Dedupe.(interface {
		Forget(ctx context.Context, hash []byte) error
	}); ok {
		if err := f.Forget(ctx, req.BodyHash[:]); err != nil {
			h.log.Warn("dedupe forget failed", "err", err)
		}
	}
}

// parse reads the headers and body and verifies the signature. A non zero
// status means the request was refused with that status and message.
func (h *Handler) parse(ctx context.Context, w http.ResponseWriter, r *http.Request) (*Request, int, string) {
	tsText := strings.TrimSpace(r.Header.Get(HeaderTS))
	fromText := strings.TrimSpace(r.Header.Get(HeaderFrom))
	toText := strings.TrimSpace(r.Header.Get(HeaderTo))
	sigText := strings.TrimSpace(r.Header.Get(HeaderSig))
	if tsText == "" || toText == "" || sigText == "" {
		return nil, http.StatusBadRequest, "missing x-veil headers"
	}
	ts, err := strconv.ParseInt(tsText, 10, 64)
	if err != nil || ts <= 0 {
		return nil, http.StatusBadRequest, "bad x-veil-ts"
	}
	sig, err := hex.DecodeString(sigText)
	if err != nil || len(sig) != sha256.Size {
		return nil, http.StatusBadRequest, "bad x-veil-sig"
	}
	to, err := NormalizeAddress(toText)
	if err != nil {
		return nil, http.StatusBadRequest, "bad x-veil-to"
	}
	from := ""
	if fromText != "" && fromText != "<>" {
		from, err = NormalizeAddress(fromText)
		if err != nil {
			return nil, http.StatusBadRequest, "bad x-veil-from"
		}
	}
	_, domain, _ := alias.SplitAddress(to)

	// Read the body before the secret lookup so a wrong size is reported as
	// 413 regardless of the domain.
	r.Body = http.MaxBytesReader(w, r.Body, h.opts.MaxBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, http.StatusRequestEntityTooLarge, "message too large"
		}
		return nil, http.StatusBadRequest, "could not read body"
	}
	if len(raw) == 0 {
		return nil, http.StatusBadRequest, "empty body"
	}

	secret, err := h.opts.Secrets.WorkerSecret(ctx, domain)
	if err != nil {
		if errors.Is(err, ErrUnknownDomain) {
			h.log.Warn("ingress for unknown domain", "domain", domain)
			return nil, http.StatusUnauthorized, "unknown domain"
		}
		h.log.Error("secret lookup failed", "domain", domain, "err", err)
		return nil, http.StatusInternalServerError, "internal error"
	}
	if len(secret) == 0 {
		h.log.Warn("domain has no worker secret", "domain", domain)
		return nil, http.StatusUnauthorized, "worker secret not set"
	}

	bodyHash := sha256.Sum256(raw)
	// The signature covers the header values exactly as the worker sent them,
	// not the normalized forms.
	want := Sign(secret, tsText, fromText, toText, bodyHash)
	if !hmac.Equal(sig, want) {
		h.log.Warn("bad signature", "domain", domain)
		return nil, http.StatusUnauthorized, "bad signature"
	}
	now := h.opts.Now().Unix()
	if d := now - ts; d > int64(h.opts.Window/time.Second) || -d > int64(h.opts.Window/time.Second) {
		h.log.Warn("stale timestamp", "domain", domain, "skew_s", d)
		return nil, http.StatusUnauthorized, "timestamp outside window"
	}
	return &Request{TS: ts, From: from, To: to, Domain: domain, Raw: raw, BodyHash: bodyHash}, 0, ""
}

// SigningString is the exact byte string the worker signs.
func SigningString(ts, from, to string, bodyHash [32]byte) string {
	return ts + "\n" + from + "\n" + to + "\n" + hex.EncodeToString(bodyHash[:])
}

// Sign returns the raw HMAC-SHA256 over SigningString. Hex encode it for the
// x-veil-sig header; SignHex does that.
func Sign(secret []byte, ts, from, to string, bodyHash [32]byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(SigningString(ts, from, to, bodyHash)))
	return m.Sum(nil)
}

// SignHex returns the x-veil-sig header value for a body. Tests and the
// worker simulator use it.
func SignHex(secret []byte, ts, from, to string, body []byte) string {
	return hex.EncodeToString(Sign(secret, ts, from, to, sha256.Sum256(body)))
}

// NormalizeAddress lowercases an envelope address, strips angle brackets and
// IDNA encodes the domain (alias.NormalizeEnvelopeAddress, shared with the
// port 25 listener). It is exported so the hooks handler and tests agree
// with the ingress on the form passed to the pipeline.
func NormalizeAddress(address string) (string, error) {
	norm, ok := alias.NormalizeEnvelopeAddress(address)
	if !ok {
		return "", errors.New("malformed address")
	}
	return norm, nil
}

func plain(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, msg+"\n")
}

func orDefault(s, def string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return def
	}
	return s
}

// remoteIP is the peer address without the port. The worker calls from
// Cloudflare's network; X-Forwarded-For is not trusted here because the
// signature, not the IP, authenticates the request.
func remoteIP(r *http.Request) string {
	host := r.RemoteAddr
	if i := strings.LastIndexByte(host, ':'); i > 0 && !strings.HasSuffix(host, "]") {
		host = host[:i]
	}
	return strings.Trim(host, "[]")
}
