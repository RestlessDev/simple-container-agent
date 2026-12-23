// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// webhookEvents returns the events the fake CP received by webhook.
func webhookEvents(t *testing.T, agentID string) []apitypes.Event {
	t.Helper()
	resp, err := http.Get(env.FakeCPAdmin + "/admin/agents/" + agentID + "/events")
	if err != nil {
		t.Fatalf("webhook events: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out struct {
		Items []apitypes.Event `json:"items"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("webhook events: %v", err)
	}
	return out.Items
}

// oomContainer returns the container a service.oom event for the
// deployment names, or "" when there is no such event.
func oomContainer(evs []apitypes.Event, depID string) string {
	for _, ev := range evs {
		var data struct {
			ContainerID string `json:"container_id"`
		}
		if ev.Type == apitypes.EventServiceOOM && ev.DeploymentID == depID && ev.Service == "hog" {
			_ = json.Unmarshal(ev.Data, &data)
			return data.ContainerID
		}
	}
	return ""
}

// A service that goes over its memory limit is reported as service.oom,
// in GET /events and by webhook, also when Podman restarts it at once.
func TestE2E_OOMReported(t *testing.T) {
	requireVM(t)
	registerAgent(t)
	c := newClient(t, env.AgentURL())
	waitAgentUp(t, c)
	ctx := context.Background()
	info, err := c.AgentInfo(ctx)
	if err != nil {
		t.Fatal(err)
	}

	hookURL := "https://" + net.JoinHostPort(env.HostIP, env.FakeCPPort) + "/api/agents/webhook"
	if err := c.PutWebhooks(ctx, apitypes.WebhooksRequest{URL: hookURL, Events: []string{"*"}}); err != nil {
		t.Fatalf("register webhook: %v", err)
	}

	for _, restart := range []string{"no", "always"} {
		t.Run("restart="+restart, func(t *testing.T) {
			id := "e2e-oom-" + randSuffix()
			purgeOnCleanup(t, id)
			mem := int64(64 << 20)
			deployOK(t, c, apitypes.DeploymentRequest{
				DeploymentID: id,
				Compose: "services:\n  hog:\n    image: docker.io/library/alpine:latest\n    restart: \"" + restart + "\"\n" +
					"    command: [\"sh\", \"-c\", \"sleep 8; exec tail /dev/zero\"]\n",
				Services: map[string]apitypes.ServiceOverlay{"hog": {Resources: &apitypes.ServiceResources{MemoryBytes: &mem}}},
			})
			var local, hook string
			waitFor(t, 60*time.Second, func() bool {
				seq, err := c.Events(ctx, 0, false)
				if err != nil {
					return false
				}
				var evs []apitypes.Event
				for ev := range seq {
					evs = append(evs, ev)
				}
				local = oomContainer(evs, id)
				hook = oomContainer(webhookEvents(t, info.AgentID), id)
				return local != "" && hook != ""
			})
			if local == "" {
				t.Errorf("GET /events has no service.oom with a container_id")
			}
			if hook == "" {
				t.Errorf("the webhook got no service.oom with a container_id")
			}
			if local != hook {
				t.Errorf("container_id differs: events %q, webhook %q", local, hook)
			}
		})
	}
}
