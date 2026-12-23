// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// An agent installed with SCA_FEATURES=allow_setuid,image_builds needs only
// the fleet flags to offer both; nobody edits its config.yaml.
func TestE2E_InstalledWithFeatures(t *testing.T) {
	requireVM(t)
	features := strings.Split(os.Getenv("SCA_E2E_FEATURES"), ",")
	if !slices.Contains(features, "allow_setuid") || !slices.Contains(features, "image_builds") {
		t.Skip("the agent was not installed with SCA_FEATURES=allow_setuid,image_builds")
	}
	registerAgent(t)
	c := newClient(t, env.AgentURL())
	waitAgentUp(t, c)
	pushFeatureFlags(t, c, time.Now().Unix(), map[string]bool{
		"allow_setuid": true, "image_builds": true, "nested_containers": true, "exec": true,
	})
	info, err := c.AgentInfo(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		"allow_setuid": true, "image_builds": true, "host_restarts": true,
		"nested_containers": false, "exec": false, // not named at the install
	} {
		if got := info.Capabilities[name]; got != want {
			t.Errorf("capability %s = %v, want %v", name, got, want)
		}
	}
}
