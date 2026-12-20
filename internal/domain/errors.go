// Package domain holds qits-network-access's domain model, validation,
// WireGuard config rendering, tunnel address allocation, peer registry, and
// private edge store.
package domain

import "errors"

// ErrorKind maps a domain refusal to an HTTP status code.
type ErrorKind int

const (
	KindBadRequest ErrorKind = iota + 1
	KindForbidden
	KindNotFound
	KindConflict
	KindUnavailable
)

// Error is a domain refusal turned into an HTTP status and JSON ErrorBody.
// Message never carries a WireGuard key.
type Error struct {
	Kind    ErrorKind
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Message }

// WithCode returns a copy of e carrying the machine-readable code.
func (e *Error) WithCode(code string) *Error {
	return &Error{Kind: e.Kind, Code: code, Message: e.Message}
}

func BadRequest(msg string) *Error  { return &Error{Kind: KindBadRequest, Message: msg} }
func Forbidden(msg string) *Error   { return &Error{Kind: KindForbidden, Message: msg} }
func NotFound(msg string) *Error    { return &Error{Kind: KindNotFound, Message: msg} }
func Conflict(msg string) *Error    { return &Error{Kind: KindConflict, Message: msg} }
func Unavailable(msg string) *Error { return &Error{Kind: KindUnavailable, Message: msg} }

// AsError extracts a *Error from err, if present.
func AsError(err error) (*Error, bool) {
	var e *Error
	if errors.As(err, &e) {
		return e, true
	}
	return nil, false
}

// Machine-readable conflict/unavailability error codes (qits-4229).
const (
	CodeTaken       = "taken"
	CodeNotEnrolled = "not-enrolled"
	CodeNoEdge      = "no-edge"
)
