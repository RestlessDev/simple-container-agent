// SPDX-License-Identifier: Apache-2.0

package compose_test

import (
	"context"
	"fmt"

	"github.com/RestlessDev/simple-container-agent/pkg/compose"
)

// A linter can predict what an agent will accept without running one.
func Example() {
	doc := []byte(`services:
  web:
    image: ghcr.io/acme/web:${TAG:-1.4}
    privileged: true
    volumes:
      - /srv/data:/data
`)
	p, err := compose.Parse(context.Background(), doc, map[string]string{}, "demo")
	if err != nil {
		fmt.Println("parse:", err)
		return
	}
	fmt.Println(p.Services[0].Image)
	pol := compose.Policy{MaxServices: 32, MaxPortsPerService: 128, MaxEnvBytes: 64 << 10}
	for _, v := range compose.Check(p, pol) {
		fmt.Println(v.Rule, v.Path)
	}
	// Output:
	// ghcr.io/acme/web:1.4
	// bind_mount services.web.volumes[0]
	// privileged services.web.privileged
}

// An edition that runs stacks on the user's own machine can allow
// selected host paths and privileged services.
func ExamplePolicy_personal() {
	doc := []byte(`services:
  web:
    image: nginx
    privileged: true
    volumes:
      - ./src:/src
      - /home/me/projects:/projects
      - /etc:/host-etc
`)
	p, _ := compose.Parse(context.Background(), doc, nil, "demo")
	pol := compose.Policy{
		MaxServices: 32, MaxPortsPerService: 128, MaxEnvBytes: 64 << 10,
		BindMounts: compose.BindMountsAllowList, BindMountPaths: []string{".", "/home/me"},
		AllowPrivileged: true,
	}
	for _, v := range compose.Check(p, pol) {
		fmt.Println(v.Rule, v.Path)
	}
	// Output:
	// bind_mount services.web.volumes[2]
}
