// SPDX-License-Identifier: Apache-2.0

package client_test

import (
	"context"
	"log"

	"github.com/RestlessDev/simple-container-agent/pkg/client"
)

// ExampleClient demonstrates the end-to-end flow: create a client, list
// deployments, and create one. It is not run (no Output comment) because
// it needs a live agent.
func ExampleClient() {
	c, err := client.New(client.Options{
		BaseURL:      "https://10.77.0.1:8443",
		AgentSPKIPin: "sha256:<agent-tls-spki>",
		SignKey:      nil, // set the agent's signing key here
		KeyID:        "k1",
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()
	list, err := c.ListDeployments(ctx, client.ListOptions{State: "running"})
	if err != nil {
		log.Fatal(err)
	}
	_ = list
}
