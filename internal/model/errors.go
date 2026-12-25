package model

import (
	"fmt"
	"net/http"
)

// Error is the one error type that crosses the service to handler boundary.
// Services return it when business rules decide the HTTP status and the
// section 6 error code (409 destination_unverified, 422 invalid with fields).
// Handlers pass any error to httpapi.WriteError, which recognises *Error and
// the sentinels below.
type Error struct {
	Status  int               `json:"-"`
	Code    string            `json:"code"`
	Message string            `json:"message"`
	Fields  map[string]string `json:"fields,omitempty"`
	// RetryAfter, in seconds, becomes the Retry-After header for 429 and 503.
	RetryAfter int `json:"-"`
}

// Error implements the error interface.
func (e *Error) Error() string {
	if e.Message == "" {
		return e.Code
	}
	return e.Code + ": " + e.Message
}

// Is lets errors.Is match a sentinel by code: errors.Is(err, ErrNotFound) is
// true for any *Error whose Code is "not_found".
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	if !ok {
		return false
	}
	return t.Code == e.Code
}

// Errorf returns an *Error with a formatted message.
func Errorf(status int, code, format string, args ...any) *Error {
	return &Error{Status: status, Code: code, Message: fmt.Sprintf(format, args...)}
}

// Sentinels for the common section 6 outcomes. Return them directly, wrap
// them with %w, or build a fresh *Error with the same Code and a better
// message; errors.Is works for all three.
var (
	ErrBadRequest     = &Error{Status: http.StatusBadRequest, Code: "bad_request", Message: "The request could not be understood."}
	ErrUnauthed       = &Error{Status: http.StatusUnauthorized, Code: "unauthenticated", Message: "Authentication required."}
	ErrForbidden      = &Error{Status: http.StatusForbidden, Code: "forbidden", Message: "Not allowed."}
	ErrCSRF           = &Error{Status: http.StatusForbidden, Code: "csrf", Message: "Cross site request refused."}
	ErrScope          = &Error{Status: http.StatusForbidden, Code: "scope", Message: "This token may not call this route."}
	ErrOrigin         = &Error{Status: http.StatusForbidden, Code: "origin", Message: "Origin does not match the token."}
	ErrNotFound       = &Error{Status: http.StatusNotFound, Code: "not_found", Message: "Not found."}
	ErrConflict       = &Error{Status: http.StatusConflict, Code: "conflict", Message: "The request conflicts with the current state."}
	ErrInvalid        = &Error{Status: http.StatusUnprocessableEntity, Code: "invalid", Message: "One or more fields are invalid."}
	ErrVaultLocked    = &Error{Status: http.StatusLocked, Code: "vault_locked", Message: "The vault is locked."}
	ErrRateLimited    = &Error{Status: http.StatusTooManyRequests, Code: "rate_limited", Message: "Too many requests.", RetryAfter: 60}
	ErrBusy           = &Error{Status: http.StatusServiceUnavailable, Code: "busy", Message: "The server is busy, try again shortly.", RetryAfter: 5}
	ErrNotImplemented = &Error{Status: http.StatusNotImplemented, Code: "not_implemented", Message: "Not available in this release."}
	ErrInternal       = &Error{Status: http.StatusInternalServerError, Code: "internal", Message: "Internal error."}
)

// Conflict returns a 409 with a specific code such as destination_unverified.
func Conflict(code, message string) *Error {
	return &Error{Status: http.StatusConflict, Code: code, Message: message}
}

// Invalid returns a 422 invalid error carrying per field messages.
func Invalid(fields map[string]string) *Error {
	return &Error{Status: http.StatusUnprocessableEntity, Code: "invalid", Message: "One or more fields are invalid.", Fields: fields}
}

// NotFound returns a 404 with a message naming the missing thing.
func NotFound(what string) *Error {
	return &Error{Status: http.StatusNotFound, Code: "not_found", Message: what + " not found."}
}

// BadRequest returns a 400 with a plain sentence.
func BadRequest(message string) *Error {
	return &Error{Status: http.StatusBadRequest, Code: "bad_request", Message: message}
}
