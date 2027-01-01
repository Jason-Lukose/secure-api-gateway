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
	CodeLoop           = "loop_detected"
	CodeInternal       = "internal_error"
	CodeMethod         = "method_not_allowed"
	CodeNoCredential   = "missing_credential"
	CodeBadCredential  = "invalid_credential" //nolint:gosec // an error code, not a secret
	CodeManyCredential = "multiple_credentials"
	CodeScope          = "insufficient_scope"
	CodeRateLimited    = "rate_limited"
	CodeUnavailable    = "temporarily_unavailable"

	// The webhook API under /_gateway/v1.
	CodeInvalidRequest    = "invalid_request"
	CodeNotFound          = "not_found"
	CodeKeyRequired       = "api_key_required" //nolint:gosec // an error code, not a secret
	CodeEndpointLimit     = "endpoint_limit"
	CodeTooManySecrets    = "too_many_secrets" //nolint:gosec // an error code, not a secret
	CodeDeliveryPending   = "delivery_pending"
	CodeEndpointDisabled  = "endpoint_disabled"
	CodeIdempotencyReused = "idempotency_key_reused"

	// The admin API of the console.
	CodeNotSignedIn       = "not_signed_in"
	CodeAlreadyExists     = "already_exists"
	CodeHostNotAssigned   = "host_not_assigned"
	CodeClientDisabled    = "client_disabled"
	CodeConflict          = "conflict"
	CodeConsoleStoreError = "unavailable"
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
