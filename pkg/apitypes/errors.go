// SPDX-License-Identifier: Apache-2.0

package apitypes

// ErrorBody is the wire shape of every non-2xx response (guide §9.4).
type ErrorBody struct {
	Error ErrorDetail `json:"error"`
}

// ErrorDetail is one error object (guide §9.4, §20).
type ErrorDetail struct {
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
}

// ErrorCodes is this package's own copy of the 27 canonical error codes
// (guide §20). internal/apierr owns the constants; this public copy exists
// because pkg/apitypes may not import internal/. A test compares the two.
var ErrorCodes = []string{
	"invalid_body",
	"invalid_request",
	"invalid_compose",
	"invalid_idempotency_key",
	"id_mismatch",
	"unauthorized",
	"forbidden",
	"not_found",
	"deployment_exists",
	"insufficient_capacity",
	"host_disk_low",
	"operation_in_progress",
	"idempotency_key_reused",
	"conflict",
	"port_unavailable",
	"stale_generation",
	"backup_in_progress",
	"payload_too_large",
	"policy_violation",
	"image_pull_failed",
	"post_deploy_failed",
	"invalid_config",
	"invalid_sealed_value",
	"backup_verification_failed",
	"rate_limited",
	"internal",
	"not_ready",
}
