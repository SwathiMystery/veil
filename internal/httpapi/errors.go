package httpapi

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/SwathiMystery/veil/internal/model"
	"github.com/SwathiMystery/veil/internal/vault"
)

// Error is the API error of section 6, shared with services through model.
type Error = model.Error

type errorBody struct {
	Error *model.Error `json:"error"`
}

// Classify turns any error into the *model.Error that will be written:
// *model.Error as is, vault and database sentinels by mapping, everything
// else 500 internal without leaking the text.
func Classify(err error) *model.Error {
	if err == nil {
		return model.ErrInternal
	}
	var e *model.Error
	if errors.As(err, &e) {
		if e.Status == 0 {
			cp := *e
			cp.Status = http.StatusInternalServerError
			return &cp
		}
		return e
	}
	var mbe *http.MaxBytesError
	switch {
	case errors.Is(err, vault.ErrLocked):
		return model.ErrVaultLocked
	case errors.Is(err, vault.ErrBadPassword):
		return model.ErrUnauthed
	case errors.Is(err, vault.ErrBusy):
		return model.ErrBusy
	case errors.Is(err, vault.ErrNotImplemented):
		return model.ErrNotImplemented
	case errors.Is(err, vault.ErrNotInitialized):
		return model.Conflict("not_initialized", "Run setup first.")
	case errors.Is(err, sql.ErrNoRows):
		return model.ErrNotFound
	case errors.As(err, &mbe):
		return model.BadRequest("Request body is too large.")
	case errors.Is(err, context.DeadlineExceeded):
		return model.ErrBusy
	}
	return model.ErrInternal
}

// WriteError writes the section 6 error body for err, with Retry-After for
// 429 and 503. Unexpected errors are logged with their real text and sent
// as a generic 500 internal.
func WriteError(w http.ResponseWriter, err error) {
	e := Classify(err)
	var typed *model.Error
	if e.Status >= 500 && !errors.As(err, &typed) {
		// An unexpected error: log the real text, send the generic body.
		slog.Error("internal error", "err", err)
	}
	if e.RetryAfter > 0 && (e.Status == http.StatusTooManyRequests || e.Status == http.StatusServiceUnavailable) {
		w.Header().Set("Retry-After", strconv.Itoa(e.RetryAfter))
	}
	WriteJSON(w, e.Status, errorBody{Error: e})
}

// NotImplemented writes the 501 body used for routes SCOPE_R1.md defers.
func NotImplemented(w http.ResponseWriter, _ *http.Request) {
	WriteError(w, model.ErrNotImplemented)
}
