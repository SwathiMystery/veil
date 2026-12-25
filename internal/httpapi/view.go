package httpapi

import (
	"context"
	"crypto/hmac"
	"encoding/base64"
	"encoding/binary"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SwathiMystery/veil/internal/mail"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/vault"
)

// The /view routes of docs/SPEC.md sections 6 and 7.10: the HTML part of a
// message rendered inside a sandboxed iframe, its inline cid parts and its
// attachments. They are public (no cookie, no CSRF) and protected by the 10
// minute token of GET /v1/messages/{id}/view-token:
//
//	t = base64url(expiry_be64 || HMAC-SHA256(SK, "view:" + id + ":" + expiry))
//
// Nothing here sanitizes HTML. The iframe has no allow-scripts and no
// allow-same-origin, and the CSP below blocks every load the user did not
// ask for, so scripts cannot run and nothing reaches the network.

// CSP values of section 6.
const (
	viewCSP       = "default-src 'none'; img-src data: cid: 'self'; style-src 'unsafe-inline'; form-action 'none'; base-uri 'none'"
	viewCSPRemote = "default-src 'none'; img-src data: cid: 'self' https:; style-src 'unsafe-inline'; form-action 'none'; base-uri 'none'"
	attachmentCSP = "sandbox"
)

// viewTokenMACLen is the HMAC-SHA256 length inside a token.
const viewTokenMACLen = 32

// viewTokenInput is the HMAC message for a message id and expiry.
func viewTokenInput(id string, exp int64) []byte {
	return []byte("view:" + id + ":" + strconv.FormatInt(exp, 10))
}

// MakeViewToken mints the /view token for message id expiring at exp (unix
// seconds). The handler for GET /v1/messages/{id}/view-token calls it; it is
// exported so integration tests can open /view directly.
func MakeViewToken(v *vault.Vault, id string, exp int64) string {
	buf := make([]byte, 8, 8+viewTokenMACLen)
	binary.BigEndian.PutUint64(buf, uint64(exp))
	buf = append(buf, v.HMAC(viewTokenInput(id, exp))...)
	return base64.RawURLEncoding.EncodeToString(buf)
}

// CheckViewToken verifies token for message id at time now. Padded base64
// is accepted as well because some clients normalize query values.
func CheckViewToken(v *vault.Vault, id, token string, now time.Time) bool {
	if v == nil || token == "" || id == "" {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(token, "="))
	if err != nil || len(raw) != 8+viewTokenMACLen {
		return false
	}
	exp := int64(binary.BigEndian.Uint64(raw[:8]))
	if exp <= 0 || now.Unix() > exp {
		return false
	}
	want := v.HMAC(viewTokenInput(id, exp))
	return hmac.Equal(raw[8:], want)
}

type viewHandlers struct {
	d     Deps
	cache *bodyCache
}

func init() {
	Register(AreaFunc(func(mux *http.ServeMux, d Deps) {
		h := viewHandlers{d: d, cache: newBodyCache()}
		Handle(mux, d, "GET /view/{id}", P, h.html)
		Handle(mux, d, "GET /view/{id}/cid/{cid}", P, h.cid)
		Handle(mux, d, "GET /view/{id}/att/{n}", P, h.attachment)
	}))
}

// textError writes a plain text error for the view routes: they are
// rendered by a browser frame or a download, where the JSON body would be
// shown verbatim.
func textError(w http.ResponseWriter, err error) {
	e := Classify(err)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if e.RetryAfter > 0 && (e.Status == http.StatusTooManyRequests || e.Status == http.StatusServiceUnavailable) {
		w.Header().Set("Retry-After", strconv.Itoa(e.RetryAfter))
	}
	w.WriteHeader(e.Status)
	_, _ = w.Write([]byte(e.Message + "\n"))
}

var errViewToken = &model.Error{Status: http.StatusForbidden, Code: "forbidden", Message: "This link has expired. Reopen the message."}

// authorize checks the token and loads the body. The message id and the
// decoded body are returned; a false result means the response is written.
func (h viewHandlers) authorize(w http.ResponseWriter, r *http.Request) (string, *model.MessageBody, bool) {
	id := pathID(r, "id")
	if h.d.Mail == nil || h.d.Vault == nil {
		textError(w, notConfigured)
		return "", nil, false
	}
	if !CheckViewToken(h.d.Vault, id, r.URL.Query().Get("t"), time.Now()) {
		textError(w, errViewToken)
		return "", nil, false
	}
	locked := h.d.Vault.Locked()
	body, err := h.cache.get(r.Context(), id, h.loadAll, locked)
	if err != nil {
		textError(w, err)
		return "", nil, false
	}
	return id, body, true
}

// loadAll decodes every part of a message (the render of one page: the
// HTML and its inline images share this one decode through the cache).
func (h viewHandlers) loadAll(ctx context.Context, id string) (*model.MessageBody, error) {
	return h.d.Mail.Body(ctx, id, model.PartRef{})
}

// authorizePart is authorize for a single attachment download: the token
// is checked, then the body comes from the cache when a page render left
// it there, otherwise only the wanted part is decoded (a download long
// after the render must not materialise every other attachment).
func (h viewHandlers) authorizePart(w http.ResponseWriter, r *http.Request, want model.PartRef) (string, *model.MessageBody, bool) {
	id := pathID(r, "id")
	if h.d.Mail == nil || h.d.Vault == nil {
		textError(w, notConfigured)
		return "", nil, false
	}
	if !CheckViewToken(h.d.Vault, id, r.URL.Query().Get("t"), time.Now()) {
		textError(w, errViewToken)
		return "", nil, false
	}
	locked := h.d.Vault.Locked()
	if body, ok := h.cache.peek(id, locked); ok {
		return id, body, true
	}
	body, err := h.d.Mail.Body(r.Context(), id, want)
	if err != nil {
		textError(w, err)
		return "", nil, false
	}
	return id, body, true
}

// Body cache bounds: a decoded body is kept for bodyCacheTTL, at most
// bodyCacheMaxEntries bodies and bodyCacheMaxBytes of decoded parts in
// total, and a single body above the byte bound is served but not kept.
const (
	bodyCacheTTL        = 60 * time.Second
	bodyCacheMaxEntries = 4
	bodyCacheMaxBytes   = 32 << 20
)

// bodyCache memoizes decoded message bodies for the moment a browser needs
// them: a page render decodes the raw message once with every MIME part,
// and an HTML mail with N inline images would otherwise cost N+1 such
// passes in parallel, one per cid request. Concurrent requests for the same
// message share one load (single flight). Entries are dropped whenever the
// vault is locked so no decoded plaintext outlives the keys, and every
// request still validates its own token first. A single attachment
// download outside a render bypasses the cache and decodes just its part
// (authorizePart).
type bodyCache struct {
	mu      sync.Mutex
	entries map[string]*bodyEntry
	bytes   int
}

type bodyEntry struct {
	done chan struct{}
	body *model.MessageBody
	err  error
	exp  time.Time
	size int
}

func newBodyCache() *bodyCache {
	return &bodyCache{entries: map[string]*bodyEntry{}}
}

// bodySize is the decoded byte count an entry holds.
func bodySize(b *model.MessageBody) int {
	n := len(b.HTML)
	for i := range b.Parts {
		n += len(b.Parts[i].Data)
	}
	return n
}

// peek returns the cached body of id when a finished load is still within
// its TTL. With locked set the cache is emptied and nothing is returned.
func (c *bodyCache) peek(id string, locked bool) (*model.MessageBody, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if locked {
		c.entries, c.bytes = map[string]*bodyEntry{}, 0
		return nil, false
	}
	e, ok := c.entries[id]
	if !ok || e.body == nil || time.Now().After(e.exp) {
		return nil, false
	}
	return e.body, true
}

// get returns the body of id, loading it with load at most once per TTL.
// With locked set the cache is emptied and load runs directly.
func (c *bodyCache) get(ctx context.Context, id string, load func(context.Context, string) (*model.MessageBody, error), locked bool) (*model.MessageBody, error) {
	now := time.Now()
	c.mu.Lock()
	if locked {
		c.entries, c.bytes = map[string]*bodyEntry{}, 0
		c.mu.Unlock()
		return load(ctx, id)
	}
	for k, e := range c.entries {
		if e.body != nil && now.After(e.exp) {
			c.bytes -= e.size
			delete(c.entries, k)
		}
	}
	if e, ok := c.entries[id]; ok {
		c.mu.Unlock()
		select {
		case <-e.done:
			return e.body, e.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	e := &bodyEntry{done: make(chan struct{})}
	c.entries[id] = e
	c.mu.Unlock()

	body, err := load(ctx, id)
	c.mu.Lock()
	defer c.mu.Unlock()
	e.body, e.err = body, err
	close(e.done)
	if c.entries[id] != e {
		// Flushed by a lock while loading: nothing to keep.
		return body, err
	}
	if err != nil {
		delete(c.entries, id)
		return nil, err
	}
	e.size, e.exp = bodySize(body), now.Add(bodyCacheTTL)
	if e.size > bodyCacheMaxBytes {
		delete(c.entries, id)
		return body, nil
	}
	c.bytes += e.size
	for len(c.entries) > bodyCacheMaxEntries || c.bytes > bodyCacheMaxBytes {
		// Evict the entry expiring soonest other than the one just added.
		var oldest string
		for k, o := range c.entries {
			if o == e || o.body == nil {
				continue
			}
			if oldest == "" || o.exp.Before(c.entries[oldest].exp) {
				oldest = k
			}
		}
		if oldest == "" {
			break
		}
		c.bytes -= c.entries[oldest].size
		delete(c.entries, oldest)
	}
	return body, nil
}

// cidRef matches cid: references in attribute values and CSS url() calls.
var cidRef = regexp.MustCompile(`(?i)cid:(<?[^"'\s<>()]+>?)`)

// RewriteCIDs replaces every cid:<id> reference in html with the inline
// part route of section 7.10 carrying the same token. Angle brackets around
// the id (as some clients write them) are dropped.
func RewriteCIDs(html []byte, messageID, token string) []byte {
	prefix := "/view/" + url.PathEscape(messageID) + "/cid/"
	suffix := "?t=" + url.QueryEscape(token)
	return cidRef.ReplaceAllFunc(html, func(m []byte) []byte {
		cid := strings.Trim(string(m[len("cid:"):]), "<>")
		return []byte(prefix + url.PathEscape(cid) + suffix)
	})
}

// html: GET /view/{id}?t=&remote=1 serves the HTML part as a full document.
func (h viewHandlers) html(w http.ResponseWriter, r *http.Request) {
	id, body, ok := h.authorize(w, r)
	if !ok {
		return
	}
	if len(body.HTML) == 0 {
		textError(w, model.NotFound("HTML part"))
		return
	}
	out := RewriteCIDs(body.HTML, id, r.URL.Query().Get("t"))
	csp := viewCSP
	if QueryBool(r, "remote", false) {
		csp = viewCSPRemote
	}
	hd := w.Header()
	hd.Set("Content-Security-Policy", csp)
	hd.Set("Content-Type", "text/html; charset=utf-8")
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("X-Frame-Options", "SAMEORIGIN")
	hd.Set("Referrer-Policy", "no-referrer")
	hd.Set("Cache-Control", "private, no-store")
	hd.Set("Content-Length", strconv.Itoa(len(out)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

// findCID returns the part whose Content-ID equals cid (brackets ignored).
func findCID(parts []model.MessagePart, cid string) *model.MessagePart {
	cid = strings.Trim(cid, "<>")
	if cid == "" {
		return nil
	}
	for i := range parts {
		if strings.Trim(parts[i].CID, "<>") == cid {
			return &parts[i]
		}
	}
	return nil
}

// cid: GET /view/{id}/cid/{cid}?t= serves one inline part.
func (h viewHandlers) cid(w http.ResponseWriter, r *http.Request) {
	_, body, ok := h.authorize(w, r)
	if !ok {
		return
	}
	part := findCID(body.Parts, pathID(r, "cid"))
	if part == nil {
		textError(w, model.NotFound("inline part"))
		return
	}
	hd := w.Header()
	hd.Set("Content-Type", mail.SafeContentType(part.ContentType))
	hd.Set("Content-Security-Policy", attachmentCSP)
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Content-Disposition", "inline")
	hd.Set("Cache-Control", "private, no-store")
	hd.Set("Content-Length", strconv.Itoa(len(part.Data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(part.Data)
}

// attachment: GET /view/{id}/att/{n}?t= downloads attachment n (1 based).
func (h viewHandlers) attachment(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(pathID(r, "n"))
	if err != nil || n <= 0 {
		// The token is still checked so a bad index does not reveal
		// whether the message exists to an unauthenticated caller.
		if _, _, ok := h.authorizePart(w, r, model.PartRef{N: 1}); !ok {
			return
		}
		textError(w, model.NotFound("attachment"))
		return
	}
	_, body, ok := h.authorizePart(w, r, model.PartRef{N: n})
	if !ok {
		return
	}
	var part *model.MessagePart
	for i := range body.Parts {
		if body.Parts[i].N == n {
			part = &body.Parts[i]
			break
		}
	}
	if part == nil {
		textError(w, model.NotFound("attachment"))
		return
	}
	name := "attachment-" + strconv.Itoa(n)
	if strings.TrimSpace(part.Name) != "" {
		name = mail.SafeFilename(part.Name)
	}
	hd := w.Header()
	hd.Set("Content-Type", mail.SafeContentType(part.ContentType))
	hd.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	hd.Set("Content-Security-Policy", attachmentCSP)
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Cache-Control", "private, no-store")
	hd.Set("Content-Length", strconv.Itoa(len(part.Data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(part.Data)
}
