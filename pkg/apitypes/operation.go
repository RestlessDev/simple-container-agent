// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"encoding/json"
	"regexp"
	"time"
)

// Operation states (guide §9.3).
const (
	OpPending   = "pending"
	OpRunning   = "running"
	OpSucceeded = "succeeded"
	OpFailed    = "failed"
)

// Operation kinds (guide §9.3). Clients must treat Kind as an open string.
const (
	OpDeploymentCreate   = "deployment.create"
	OpDeploymentUpdate   = "deployment.update"
	OpDeploymentPatch    = "deployment.patch"
	OpDeploymentRedeploy = "deployment.redeploy"
	OpDeploymentStart    = "deployment.start"
	OpDeploymentStop     = "deployment.stop"
	OpDeploymentRestart  = "deployment.restart"
	OpDeploymentDelete   = "deployment.delete"
	OpDeploymentRestore  = "deployment.restore"
	OpDeploymentExec     = "deployment.exec"
	OpBackupCreate       = "backup.create"
	OpBackupVerify       = "backup.verify"
	OpBackupDelete       = "backup.delete"
	OpAgentUpgrade       = "agent.upgrade"
	OpAgentDecommission  = "agent.decommission"
)

var opIDPattern = regexp.MustCompile(`^op_[0-9a-f]{24}$`)

// IsOperationID reports whether s matches ^op_[0-9a-f]{24}$.
func IsOperationID(s string) bool { return opIDPattern.MatchString(s) }

// Operation is a long-running request record (guide §9.3).
type Operation struct {
	ID           string          `json:"id"`
	Kind         string          `json:"kind"`
	DeploymentID string          `json:"deployment_id,omitempty"`
	State        string          `json:"state"`
	CreatedAt    time.Time       `json:"created_at"`
	UpdatedAt    time.Time       `json:"updated_at"`
	Steps        []OpStep        `json:"steps"`
	Result       json.RawMessage `json:"result"` // explicit null while unfinished
	Error        *ErrorDetail    `json:"error"`  // explicit null
}

// OpStep is one named step of an operation (guide §9.3).
type OpStep struct {
	Name       string     `json:"name"`
	State      string     `json:"state"`
	Detail     string     `json:"detail,omitempty"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}
