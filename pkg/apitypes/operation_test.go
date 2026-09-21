// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"encoding/json"
	"testing"
)

func TestOperation_IDPattern(t *testing.T) {
	valid := []string{
		"op_9f2c41d07a3b5e8c1d2f3a4b",
		"op_000000000000000000000000",
		"op_ffffffffffffffffffffffff",
	}
	for _, s := range valid {
		if !IsOperationID(s) {
			t.Errorf("IsOperationID(%q) = false, want true", s)
		}
	}
	invalid := []string{
		"",
		"op_9f2c41d07a3b5e8c1d2f3a4",   // 23 hex
		"op_9f2c41d07a3b5e8c1d2f3a4b0", // 25 hex
		"op_9f2c41d07a3b5e8c1d2f3a4G",  // non-hex
		"9f2c41d07a3b5e8c1d2f3a4b",     // no prefix
		"OP_9f2c41d07a3b5e8c1d2f3a4b",  // upper prefix
	}
	for _, s := range invalid {
		if IsOperationID(s) {
			t.Errorf("IsOperationID(%q) = true, want false", s)
		}
	}
}

func TestOperation_StatesAndKindsAreConstants(t *testing.T) {
	states := []string{OpPending, OpRunning, OpSucceeded, OpFailed}
	for _, s := range states {
		if s == "" {
			t.Fatal("empty operation state constant")
		}
	}
	kinds := []string{
		OpDeploymentCreate, OpDeploymentUpdate, OpDeploymentPatch,
		OpDeploymentRedeploy, OpDeploymentStart, OpDeploymentStop,
		OpDeploymentRestart, OpDeploymentDelete, OpDeploymentRestore,
		OpDeploymentExec, OpBackupCreate, OpBackupVerify, OpBackupDelete,
		OpAgentUpgrade, OpAgentDecommission,
	}
	for _, k := range kinds {
		if k == "" {
			t.Fatal("empty operation kind constant")
		}
	}
}

func TestOperation_NullResultAndErrorAreExplicit(t *testing.T) {
	op := Operation{
		ID:    "op_9f2c41d07a3b5e8c1d2f3a4b",
		Kind:  OpDeploymentCreate,
		State: OpRunning,
	}
	b, err := json.Marshal(op)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if v, ok := m["result"]; !ok || v != nil {
		t.Errorf("result = %v, want explicit null", m["result"])
	}
	if v, ok := m["error"]; !ok || v != nil {
		t.Errorf("error = %v, want explicit null", m["error"])
	}
}
