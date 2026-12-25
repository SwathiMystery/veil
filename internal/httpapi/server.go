// Package httpapi hosts the HTTP API of docs/SPEC.md section 6: the mux, the
// middleware chain, JSON helpers and the error model. Handler files register
// themselves as Areas from init(), so New never changes when a route is
// added.
package httpapi

import (
	"log/slog"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/SwathiMystery/veil/internal/config"
	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/version"
)

// Middleware wraps a handler.
type Middleware func(http.Handler) http.Handler

// Area is one handler file. Register adds its routes to the mux with the Go
// 1.22 method patterns ("GET /v1/identities/{id}") and wraps each one in
// Guard(d, access).
type Area interface {
	Register(mux *http.ServeMux, d Deps)
}

// AreaFunc adapts a function to Area.
type AreaFunc func(mux *http.ServeMux, d Deps)

// Register calls f.
func (f AreaFunc) Register(mux *http.ServeMux, d Deps) { f(mux, d) }

var (
	areasMu sync.Mutex
	areas   []Area
)

// Register adds an area; handler files call it from init(). New registers
// every area in registration order.
func Register(a Area) {
	areasMu.Lock()
	defer areasMu.Unlock()
	areas = append(areas, a)
}

func registeredAreas() []Area {
	areasMu.Lock()
	defer areasMu.Unlock()
	return append([]Area(nil), areas...)
}

// New builds the handler: health and the JSON 404 for unknown /v1 paths are
// registered here (see apiFallback), every Area adds its routes, and the result is wrapped in
// Chain (middleware.go). Static UI routes ("/", "/app/") belong to the web
// area, so nothing here claims "/".
func New(cfg config.Config, d Deps) http.Handler {
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, struct {
			OK      bool   `json:"ok"`
			Version string `json:"version"`
		}{true, version.Version})
	})
	for _, a := range registeredAreas() {
		a.Register(mux, d)
	}
	var h http.Handler = apiFallback(mux)
	mws := Chain(cfg, d)
	for i := len(mws) - 1; i >= 0; i-- {
		h = mws[i](h)
	}
	return h
}

// apiFallback gives unmatched /v1/ requests the JSON error model: 405
// method_not_allowed with the mux's Allow header when the path exists for
// other methods, 404 not_found otherwise. Everything else (the SPA under /)
// is served by the mux unchanged.
func apiFallback(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/") {
			if h, pattern := mux.Handler(r); pattern == "" {
				probe := &probeWriter{header: http.Header{}}
				h.ServeHTTP(probe, r)
				if probe.status == http.StatusMethodNotAllowed {
					if allow := probe.header.Get("Allow"); allow != "" {
						w.Header().Set("Allow", allow)
					}
					WriteError(w, &model.Error{Status: http.StatusMethodNotAllowed, Code: "method_not_allowed", Message: "Method not allowed for this path."})
					return
				}
				WriteError(w, model.ErrNotFound)
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

// probeWriter captures the status and headers of the mux's built in
// fallback handler and discards its body.
type probeWriter struct {
	header http.Header
	status int
}

func (p *probeWriter) Header() http.Header         { return p.header }
func (p *probeWriter) WriteHeader(code int)        { p.status = code }
func (p *probeWriter) Write(b []byte) (int, error) { return len(b), nil }

// Handle registers pattern on mux with the route's access legend applied
// through Guard. Handler files use it so every route states its auth in one
// place.
func Handle(mux *http.ServeMux, d Deps, pattern string, a Access, h http.HandlerFunc) {
	mux.Handle(pattern, Guard(d, a)(h))
}

// Recover turns a handler panic into a 500 and logs the stack.
func Recover(log *slog.Logger) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if p := recover(); p != nil {
					if p == http.ErrAbortHandler {
						panic(p)
					}
					log.Error("handler panic", "panic", p, "path", r.URL.Path, "stack", string(debug.Stack()))
					WriteError(w, model.ErrInternal)
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// statusWriter records the status for the request log.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// RequestLog logs method, path, status and duration at debug level, and at
// warn for 5xx. Query strings are not logged (they can carry view tokens).
func RequestLog(log *slog.Logger) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			sw := &statusWriter{ResponseWriter: w}
			next.ServeHTTP(sw, r)
			status := sw.status
			if status == 0 {
				status = http.StatusOK
			}
			attrs := []any{"method", r.Method, "path", r.URL.Path, "status", status, "ms", time.Since(start).Milliseconds()}
			if status >= 500 && status != http.StatusNotImplemented {
				log.Warn("request", attrs...)
			} else {
				log.Debug("request", attrs...)
			}
		})
	}
}
