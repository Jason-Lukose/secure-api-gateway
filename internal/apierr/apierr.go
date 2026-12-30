// Package apierr writes the gateway's own error responses. Clients get a stable
// code and the request ID, never internal details.
package apierr

import (
	"encoding/json"
	"net/http"
)

// RequestIDHeader carries the gateway's request ID on every response (S-29).
const RequestIDHeader = "X-Request-Id"

// Stable error codes. Clients may depend on these, so do not rename them.
const (
	CodeBadPath        = "ambiguous_path"
	CodeBadQuery       = "malformed_query"
	CodeBadBody        = "malformed_body"
	CodeNoRoute        = "no_route"
	CodeForbidden      = "forbidden"
	CodeBodyTooLarge   = "body_too_large"
	CodeBodyTimeout    = "body_timeout"
	CodeUpgrade        = "upgrade_not_supported"
	CodeBackendDown    = "backend_unavailable"
	CodeBackendTimeout = "backend_timeout"
	CodeInternal       = "internal_error"
	CodeMethod         = "method_not_allowed"
)

type body struct {
	Error     detail `json:"error"`
	RequestID string `json:"request_id"`
}

type detail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Write sends a JSON error. It reads the request ID from the response header,
// which the observe middleware sets before any other handler runs.
func Write(w http.ResponseWriter, status int, code, message string) {
	h := w.Header()
	h.Del("Content-Length")
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body{
		Error:     detail{Code: code, Message: message},
		RequestID: h.Get(RequestIDHeader),
	})
}
