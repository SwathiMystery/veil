package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"strings"

	"github.com/SwathiMystery/veil/internal/model"
)

// Body and list limits.
const (
	DefaultMaxBody = 1 << 20 // 1 MiB for ordinary JSON bodies
	DefaultLimit   = 50
	MaxLimit       = 200
)

// WriteJSON writes v as JSON with the given status. A 204 writes no body.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	if status == http.StatusNoContent {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	if err := enc.Encode(v); err != nil {
		// Headers are gone; nothing more can be reported to the client.
		_ = err
	}
}

// NoContent writes 204.
func NoContent(w http.ResponseWriter) {
	w.WriteHeader(http.StatusNoContent)
}

// ReadJSON decodes the request body into dst with a DefaultMaxBody cap. It
// returns *model.Error (400 bad_request) for an empty body, malformed JSON,
// trailing data or an oversized body, so handlers can pass it to WriteError.
func ReadJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	return ReadJSONMax(w, r, dst, DefaultMaxBody)
}

// ReadJSONMax is ReadJSON with an explicit cap (compose with attachments
// uses 25 MiB).
func ReadJSONMax(w http.ResponseWriter, r *http.Request, dst any, max int64) error {
	if r.Body == nil {
		return model.BadRequest("Request body is empty.")
	}
	body := http.MaxBytesReader(w, r.Body, max)
	dec := json.NewDecoder(body)
	if err := dec.Decode(dst); err != nil {
		var mbe *http.MaxBytesError
		switch {
		case errors.As(err, &mbe):
			return model.BadRequest("Request body is too large.")
		case errors.Is(err, io.EOF):
			return model.BadRequest("Request body is empty.")
		}
		var se *json.SyntaxError
		var ute *json.UnmarshalTypeError
		if errors.As(err, &se) || errors.As(err, &ute) || errors.Is(err, io.ErrUnexpectedEOF) {
			return model.BadRequest("Request body is not valid JSON for this route.")
		}
		return model.BadRequest("Request body could not be read.")
	}
	if dec.More() {
		return model.BadRequest("Request body has trailing data.")
	}
	return nil
}

// ListEnvelope is the section 6 list shape.
type ListEnvelope struct {
	Items      any    `json:"items"`
	NextCursor string `json:"next_cursor"`
}

// WriteList writes {"items":[...],"next_cursor":"..."}. A nil slice is
// written as [] rather than null.
func WriteList(w http.ResponseWriter, items any, nextCursor string) {
	WriteJSON(w, http.StatusOK, ListEnvelope{Items: EmptyIfNil(items), NextCursor: nextCursor})
}

// WriteArray writes a bare JSON array (routes that return [...] directly),
// turning a nil slice into [].
func WriteArray(w http.ResponseWriter, items any) {
	WriteJSON(w, http.StatusOK, EmptyIfNil(items))
}

// EmptyIfNil returns an empty slice of the same type for a nil slice so JSON
// shows [] instead of null; other values pass through.
func EmptyIfNil(items any) any {
	if items == nil {
		return []struct{}{}
	}
	v := reflect.ValueOf(items)
	if v.Kind() == reflect.Slice && v.IsNil() {
		return reflect.MakeSlice(v.Type(), 0, 0).Interface()
	}
	return items
}

// Limit parses ?limit= with the section 6 default of 50 and cap of 200.
func Limit(r *http.Request) int {
	s := strings.TrimSpace(r.URL.Query().Get("limit"))
	if s == "" {
		return DefaultLimit
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		return DefaultLimit
	}
	if n > MaxLimit {
		return MaxLimit
	}
	return n
}

// Cursor returns the opaque ?cursor= value.
func Cursor(r *http.Request) string {
	return r.URL.Query().Get("cursor")
}

// QueryBool parses ?name=1|true|0|false; absent returns def.
func QueryBool(r *http.Request, name string, def bool) bool {
	s := strings.ToLower(strings.TrimSpace(r.URL.Query().Get(name)))
	switch s {
	case "1", "true", "yes":
		return true
	case "0", "false", "no":
		return false
	}
	return def
}
