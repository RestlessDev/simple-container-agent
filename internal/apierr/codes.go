// SPDX-License-Identifier: Apache-2.0

package apierr

// Code is a stable API error code string.
type Code = string

// Canonical error codes, in API guide §20 / API-CONTRACT.md order. The
// statuses are the single source of truth in statusTable below; call sites
// must use NewCode, never repeat a status literal.
const (
	InvalidBody              Code = "invalid_body"
	InvalidRequest           Code = "invalid_request"
	InvalidCompose           Code = "invalid_compose"
	InvalidIdempotencyKey    Code = "invalid_idempotency_key"
	IDMismatch               Code = "id_mismatch"
	Unauthorized             Code = "unauthorized"
	Forbidden                Code = "forbidden"
	NotFound                 Code = "not_found"
	DeploymentExists         Code = "deployment_exists"
	InsufficientCapacity     Code = "insufficient_capacity"
	HostDiskLow              Code = "host_disk_low"
	OperationInProgress      Code = "operation_in_progress"
	IdempotencyKeyReused     Code = "idempotency_key_reused"
	Conflict                 Code = "conflict"
	PortUnavailable          Code = "port_unavailable"
	StaleGeneration          Code = "stale_generation"
	BackupInProgress         Code = "backup_in_progress"
	PayloadTooLarge          Code = "payload_too_large"
	PolicyViolation          Code = "policy_violation"
	ImagePullFailed          Code = "image_pull_failed"
	PostDeployFailed         Code = "post_deploy_failed"
	InvalidConfig            Code = "invalid_config"
	InvalidSealedValue       Code = "invalid_sealed_value"
	BackupVerificationFailed Code = "backup_verification_failed"
	RateLimited              Code = "rate_limited"
	Internal                 Code = "internal"
	NotReady                 Code = "not_ready"
)

// The only allowed details.reason values for Unauthorized.
const (
	ReasonSignature = "signature"
	ReasonStale     = "stale"
	ReasonReplayed  = "replayed"
)

// statusTable maps each canonical code to its HTTP status.
var statusTable = map[Code]int{
	InvalidBody:              400,
	InvalidRequest:           400,
	InvalidCompose:           400,
	InvalidIdempotencyKey:    400,
	IDMismatch:               400,
	Unauthorized:             401,
	Forbidden:                403,
	NotFound:                 404,
	DeploymentExists:         409,
	InsufficientCapacity:     409,
	HostDiskLow:              409,
	OperationInProgress:      409,
	IdempotencyKeyReused:     409,
	Conflict:                 409,
	PortUnavailable:          409,
	StaleGeneration:          409,
	BackupInProgress:         409,
	PayloadTooLarge:          413,
	PolicyViolation:          422,
	ImagePullFailed:          422,
	PostDeployFailed:         422,
	InvalidConfig:            422,
	InvalidSealedValue:       422,
	BackupVerificationFailed: 422,
	RateLimited:              429,
	Internal:                 500,
	NotReady:                 503,
}

// AllCodes lists every canonical code in guide §20 order.
var AllCodes = []Code{
	InvalidBody,
	InvalidRequest,
	InvalidCompose,
	InvalidIdempotencyKey,
	IDMismatch,
	Unauthorized,
	Forbidden,
	NotFound,
	DeploymentExists,
	InsufficientCapacity,
	HostDiskLow,
	OperationInProgress,
	IdempotencyKeyReused,
	Conflict,
	PortUnavailable,
	StaleGeneration,
	BackupInProgress,
	PayloadTooLarge,
	PolicyViolation,
	ImagePullFailed,
	PostDeployFailed,
	InvalidConfig,
	InvalidSealedValue,
	BackupVerificationFailed,
	RateLimited,
	Internal,
	NotReady,
}

// StatusOf returns the canonical HTTP status for code.
func StatusOf(code Code) (int, bool) {
	s, ok := statusTable[code]
	return s, ok
}
