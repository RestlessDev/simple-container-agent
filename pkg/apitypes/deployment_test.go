// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"testing"
)

func TestDeployment_RedactedEnvHelper(t *testing.T) {
	env := map[string]string{"APP_ENV": "production", "LOG_LEVEL": "info"}
	red := RedactEnv(env)
	if len(red) != 2 {
		t.Fatalf("RedactEnv returned %d keys, want 2", len(red))
	}
	for k, v := range red {
		if v != "***" {
			t.Errorf("RedactEnv[%q] = %q, want ***", k, v)
		}
	}
	// The input is not mutated.
	if env["APP_ENV"] != "production" {
		t.Errorf("input mutated: %v", env)
	}
}
