// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"regexp"
	"strings"
	"time"
)

// Identifier and name patterns (guide §9.1).
var (
	// IDPattern matches deployment ids: ^[a-z0-9][a-z0-9-]{0,62}$.
	IDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	// NamePattern matches service, volume and network names:
	// ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$.
	NamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)
	// EnvNamePattern matches environment variable names:
	// ^[A-Za-z_][A-Za-z0-9_]*$.
	EnvNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// Input limits (guide §12.3).
const (
	MaxComposeBytes           = 256 << 10 // 256 KiB
	MaxServicesPerDeployment  = 32
	MaxPortsPerDeployment     = 128
	MaxLabels                 = 32
	PostDeployDefaultTimeoutS = 120
	PostDeployMaxTimeoutS     = 900
	StopMaxTimeoutS           = 300
	WaitMax                   = 120 * time.Second
	ListDefaultLimit          = 50
	ListMaxLimit              = 200
	// SealedInfo is the plaintext prefix of every sealed value (task 07).
	SealedInfo = "scagent-sealed-v1"
)

// IdempotencyKeyPattern matches idempotency keys (guide §9.2).
var IdempotencyKeyPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Deployment states (guide §2).
const (
	StateCreating = "creating"
	StateRunning  = "running"
	StateStopped  = "stopped"
	StateUpdating = "updating"
	StateFailed   = "failed"
	StateDeleting = "deleting"
)

// Service states (guide §2).
const (
	ServiceCreated      = "created"
	ServiceRunning      = "running"
	ServicePaused       = "paused"
	ServiceExited       = "exited"
	ServiceUnhealthy    = "unhealthy"
	ServiceCrashlooping = "crashlooping"
	ServiceDead         = "dead"
)

// Degraded reasons (guide §10.2).
const (
	DegradedTunnelStale = "tunnel_stale"
	DegradedDiskLow     = "disk_low"
	DegradedClockSkew   = "clock_skew"
)

// RedactEnv returns a copy of env with every value replaced by "***"
// (guide §11.1: deployment env values are always "***" in responses).
func RedactEnv(env map[string]string) map[string]string {
	out := make(map[string]string, len(env))
	for k := range env {
		out[k] = "***"
	}
	return out
}

var hostnameLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidHostname reports whether h is a valid hostname: RFC 1123 labels,
// lower-cased, at most 253 characters, with an optional leading `*.`
// wildcard (guide §11.1).
func ValidHostname(h string) bool {
	h = strings.TrimPrefix(h, "*.")
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if !hostnameLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// Clock is the minimal time source constructors need. internal/sys.Clock
// satisfies it.
type Clock interface {
	Now() time.Time
}

// Now returns the current time in UTC.
func Now(clk Clock) time.Time { return clk.Now().UTC() }

// UTC converts t to UTC.
func UTC(t time.Time) time.Time { return t.UTC() }

// EnvSecret is the sealed secret environment (guide §11.1): a sealed JSON
// object of secret variables, used for interpolation and `secrets:`.
type EnvSecret struct {
	Sealed SealedValue `json:"sealed"`
}
