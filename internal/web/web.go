// Package web serves the single page UI of docs/SPEC.md section 6
// (Static) and section 11: index.html for "/" and the SPA entry routes,
// the assets under /app/ with immutable caching when a ?v= build query is
// present, nosniff on everything, and a plain 404 for anything else.
//
// The UI files live in the repo root directory ui/. A go:embed pattern
// cannot reach a parent directory, so this package takes the files as an
// fs.FS: production passes the embedded tree (package ui exports it as
// ui.Files), tests and development pass os.DirFS("ui"). The root of that
// FS holds index.html, app.js, app.css and views/.
//
// Wiring in cmd/veil before httpapi.New:
//
//	if err := web.Register(web.Options{Assets: ui.Files}); err != nil { ... }
//
// Register adds the routes as an httpapi.Area, so New picks them up with
// everything else and the security headers middleware applies (CSP,
// X-Frame-Options, nosniff).
package web

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/SwathiMystery/veil/internal/httpapi"
	"github.com/SwathiMystery/veil/internal/version"
)

// IndexFile is the SPA document at the root of the assets FS.
const IndexFile = "index.html"

// AssetPrefix is the URL prefix of static files; /app/views/inbox.js maps
// to views/inbox.js in the assets FS.
const AssetPrefix = "/app/"

// BuildToken is the placeholder index.html may contain wherever it needs
// the build string, usually in the ?v= query of its script and style tags.
// Every occurrence is replaced when the page is served.
const BuildToken = "__BUILD__"

// SPARoutes are the paths that return index.html besides "/". The UI uses
// a hash router, so these are only the entry points section 6 names.
var SPARoutes = []string{"/setup", "/unlock"}

// reservedPrefixes are claimed by other areas; an unmatched path under
// them is a 404, never the SPA.
var reservedPrefixes = []string{"/v1/", "/app/", "/view/", "/ingress/", "/hooks/", "/s/", "/api/"}

// Cache-Control values.
const (
	cacheImmutable  = "public, max-age=31536000, immutable"
	cacheRevalidate = "no-cache"
	cacheIndex      = "no-store"
)

// Options configures the handler.
type Options struct {
	// Assets is the UI tree. Required.
	Assets fs.FS
	// Build is the value of the ?v= query the UI appends to asset URLs and
	// the replacement for BuildToken in index.html. Empty means the binary
	// version (version.Version plus the short commit).
	Build string
	// Logger defaults to slog.Default().
	Logger *slog.Logger
	// Cache reads every asset and computes its ETag once in New instead of
	// on each request. It is forced on when Assets is an embed.FS, whose
	// contents cannot change while the process runs. Leave it off for an
	// os.DirFS during development so edited files show up on reload.
	Cache bool
}

// asset is one precomputed entry of the cached asset table.
type asset struct {
	data []byte
	etag string
}

// Handler serves the UI. It is safe for concurrent use.
type Handler struct {
	assets fs.FS
	build  string
	log    *slog.Logger
	index  []byte
	etag   string
	// cache is nil when assets are read live on every request.
	cache map[string]*asset
}

// New validates the options, reads index.html once and returns the
// handler. It fails when Assets is nil or has no index.html.
func New(o Options) (*Handler, error) {
	if o.Assets == nil {
		return nil, errors.New("web: Options.Assets is required")
	}
	raw, err := fs.ReadFile(o.Assets, IndexFile)
	if err != nil {
		return nil, fmt.Errorf("web: reading %s: %w", IndexFile, err)
	}
	var cache map[string]*asset
	if o.Cache || isEmbedded(o.Assets) {
		cache, err = loadAssets(o.Assets)
		if err != nil {
			return nil, err
		}
	}
	build := o.Build
	if build == "" {
		build = DefaultBuild()
	}
	log := o.Logger
	if log == nil {
		log = slog.Default()
	}
	index := bytes.ReplaceAll(raw, []byte(BuildToken), []byte(build))
	return &Handler{
		assets: o.Assets,
		build:  build,
		log:    log,
		index:  index,
		etag:   etagFor(index),
		cache:  cache,
	}, nil
}

// Cached reports whether assets are served from the precomputed table.
func (h *Handler) Cached() bool { return h.cache != nil }

func isEmbedded(fsys fs.FS) bool {
	switch fsys.(type) {
	case embed.FS, *embed.FS:
		return true
	}
	return false
}

// loadAssets walks fsys once and returns every servable file with its
// ETag. Hidden segments and index.html are left out exactly as serveAsset
// refuses them, so a lookup miss in the table is a 404.
func loadAssets(fsys fs.FS) (map[string]*asset, error) {
	table := map[string]*asset{}
	err := fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name != "." && hiddenSegment(name) {
				return fs.SkipDir
			}
			return nil
		}
		if hiddenSegment(name) || name == IndexFile {
			return nil
		}
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			return fmt.Errorf("reading %s: %w", name, err)
		}
		table[name] = &asset{data: data, etag: etagFor(data)}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("web: loading assets: %w", err)
	}
	return table, nil
}

// DefaultBuild is version.Version, plus "-" and the commit when known. It
// is what the UI should send as ?v= so a new binary busts the cache.
func DefaultBuild() string {
	b := version.Version
	if version.Commit != "" {
		b += "-" + version.Commit
	}
	return b
}

// Build returns the build string in use.
func (h *Handler) Build() string { return h.build }

// Register implements httpapi.Area: the exact root, the SPA entry routes
// and the asset prefix. Everything is public (the UI itself holds no
// secrets; the API behind it does the authentication). The catch-all "/"
// is deliberately not claimed so httpapi keeps its JSON 404 and 405 for
// unknown /v1/ paths; the UI routes by hash, so no deeper path needs the
// page.
func (h *Handler) Register(mux *http.ServeMux, d httpapi.Deps) {
	httpapi.Handle(mux, d, "GET /{$}", httpapi.P, h.serveRoot)
	httpapi.Handle(mux, d, "GET /"+IndexFile, httpapi.P, h.serveRoot)
	for _, p := range SPARoutes {
		httpapi.Handle(mux, d, "GET "+p, httpapi.P, h.serveRoot)
	}
	httpapi.Handle(mux, d, "GET "+AssetPrefix, httpapi.P, h.serveAsset)
}

// Register builds a Handler from o and registers it with httpapi so
// httpapi.New serves the UI. Call it once at startup before httpapi.New.
func Register(o Options) (*Handler, error) {
	h, err := New(o)
	if err != nil {
		return nil, err
	}
	httpapi.Register(h)
	return h, nil
}

// ServeHTTP routes GET and HEAD requests the same way Register does, for
// use without the API mux (the package tests, or a standalone static
// server). The binary itself goes through Register.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if strings.HasPrefix(r.URL.Path, AssetPrefix) {
		h.serveAsset(w, r)
		return
	}
	h.serveRoot(w, r)
}

// serveRoot returns index.html for "/", the SPA entry routes and any other
// extensionless path outside the reserved prefixes (the SPA shows its own
// not found view for those). Paths that look like files, and anything
// under a reserved prefix, get a plain 404.
func (h *Handler) serveRoot(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if p == "/"+IndexFile {
		http.Redirect(w, r, "/", http.StatusMovedPermanently)
		return
	}
	if !h.isSPAPath(p) {
		notFound(w)
		return
	}
	hdr := w.Header()
	hdr.Set("Content-Type", "text/html; charset=utf-8")
	hdr.Set("Cache-Control", cacheIndex)
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("ETag", h.etag)
	if r.Header.Get("If-None-Match") == h.etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	hdr.Set("Content-Length", fmt.Sprint(len(h.index)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(h.index)
	}
}

func (h *Handler) isSPAPath(p string) bool {
	if p == "/" {
		return true
	}
	for _, s := range SPARoutes {
		if p == s {
			return true
		}
	}
	for _, pre := range reservedPrefixes {
		if strings.HasPrefix(p, pre) || p == strings.TrimSuffix(pre, "/") {
			return false
		}
	}
	// Anything with a file extension in its last segment is a file lookup,
	// not a page.
	last := p[strings.LastIndex(p, "/")+1:]
	if strings.Contains(last, ".") {
		return false
	}
	return true
}

// serveAsset serves one file from the assets FS. A ?v= query makes the
// response immutable for a year; without it the browser must revalidate.
// Directory requests, hidden files, the raw index.html and any path that
// is not already clean (dot segments, doubled slashes) are 404. With the
// cache on, the bytes and ETag come from the table built in New; without
// it the file is read on every request so edits show up live.
func (h *Handler) serveAsset(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, AssetPrefix)
	if name == "" || path.Clean("/"+name) != "/"+name || !fs.ValidPath(name) || hiddenSegment(name) || name == IndexFile {
		notFound(w)
		return
	}
	var a *asset
	if h.cache != nil {
		a = h.cache[name]
		if a == nil {
			notFound(w)
			return
		}
	} else {
		var err error
		a, err = h.readAsset(name)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				notFound(w)
				return
			}
			h.log.Warn("web: reading asset", "name", name, "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
	}
	hdr := w.Header()
	hdr.Set("Content-Type", contentType(name))
	hdr.Set("X-Content-Type-Options", "nosniff")
	if r.URL.Query().Get("v") != "" {
		hdr.Set("Cache-Control", cacheImmutable)
	} else {
		hdr.Set("Cache-Control", cacheRevalidate)
	}
	hdr.Set("ETag", a.etag)
	if r.Header.Get("If-None-Match") == a.etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	// The zero time makes ServeContent skip Last-Modified; the ETag above
	// carries the conditional requests.
	http.ServeContent(w, r, "", zeroTime, bytes.NewReader(a.data))
}

// readAsset reads one regular file from the live FS. Directories and
// missing files return fs.ErrNotExist.
func (h *Handler) readAsset(name string) (*asset, error) {
	f, err := h.assets.Open(name)
	if err != nil {
		return nil, fs.ErrNotExist
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() {
		return nil, fs.ErrNotExist
	}
	data, err := io.ReadAll(io.LimitReader(f, 32<<20))
	if err != nil {
		return nil, err
	}
	return &asset{data: data, etag: etagFor(data)}, nil
}

func hiddenSegment(name string) bool {
	for _, seg := range strings.Split(name, "/") {
		if strings.HasPrefix(seg, ".") || strings.HasPrefix(seg, "_") {
			return true
		}
	}
	return false
}

// contentType picks the media type by extension with explicit entries for
// the types the UI ships, so the result does not depend on the host's mime
// tables.
func contentType(name string) string {
	switch strings.ToLower(path.Ext(name)) {
	case ".js", ".mjs":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".html":
		return "text/html; charset=utf-8"
	case ".json", ".map":
		return "application/json; charset=utf-8"
	case ".webmanifest":
		return "application/manifest+json"
	case ".svg":
		return "image/svg+xml"
	case ".png":
		return "image/png"
	case ".ico":
		return "image/x-icon"
	case ".woff2":
		return "font/woff2"
	case ".woff":
		return "font/woff"
	case ".txt":
		return "text/plain; charset=utf-8"
	}
	if t := mime.TypeByExtension(path.Ext(name)); t != "" {
		return t
	}
	return "application/octet-stream"
}

// zeroTime is passed to http.ServeContent so it emits no Last-Modified.
var zeroTime time.Time

func etagFor(b []byte) string {
	sum := sha256.Sum256(b)
	return `"` + hex.EncodeToString(sum[:16]) + `"`
}

func notFound(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", cacheRevalidate)
	http.Error(w, "not found", http.StatusNotFound)
}
