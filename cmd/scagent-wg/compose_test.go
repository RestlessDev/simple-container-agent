// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
)

// composeFile is the subset of the compose schema we assert on.
type composeFile struct {
	Services map[string]composeService `yaml:"services"`
	Volumes  map[string]any            `yaml:"volumes"`
}

type composeService struct {
	Image       string   `yaml:"image"`
	CapAdd      []string `yaml:"cap_add"`
	NetworkMode string   `yaml:"network_mode"`
	DependsOn   []string `yaml:"depends_on"`
	Ports       []string `yaml:"ports"`
	Volumes     []string `yaml:"volumes"`
	Environment []string `yaml:"environment"`
}

func TestComposeExample_MatchesGuideSkeleton(t *testing.T) {
	path := filepath.Join("..", "..", "docs", "deploy", "core-compose.example.yaml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read compose file: %v", err)
	}
	var cf composeFile
	if err := yaml.Unmarshal(raw, &cf); err != nil {
		t.Fatalf("parse compose file: %v", err)
	}

	wg, ok := cf.Services["wg"]
	if !ok {
		t.Fatal("missing wg service")
	}
	if wg.Image == "" {
		t.Error("wg service missing image")
	}
	if !contains(wg.CapAdd, "NET_ADMIN") {
		t.Errorf("wg cap_add = %v, want NET_ADMIN", wg.CapAdd)
	}
	if wg.NetworkMode != "" {
		t.Errorf("wg network_mode = %q, want empty (default)", wg.NetworkMode)
	}
	// Ports published on the wg service.
	if !contains(wg.Ports, "80:80") || !contains(wg.Ports, "443:443") || !contains(wg.Ports, "51820:51820/udp") {
		t.Errorf("wg ports = %v, want 80:80, 443:443, 51820:51820/udp", wg.Ports)
	}
	// Volumes: wgkeys and wgpeers.
	if !contains(wg.Volumes, "wgkeys:/var/lib/scagent-wg") || !contains(wg.Volumes, "wgpeers:/etc/scagent-wg/peers.d") {
		t.Errorf("wg volumes = %v, want wgkeys and wgpeers", wg.Volumes)
	}

	core, ok := cf.Services["core"]
	if !ok {
		t.Fatal("missing core service")
	}
	if core.NetworkMode != "service:wg" {
		t.Errorf("core network_mode = %q, want service:wg", core.NetworkMode)
	}
	if !contains(core.DependsOn, "wg") {
		t.Errorf("core depends_on = %v, want wg", core.DependsOn)
	}
	if !contains(core.Volumes, "wgkeys:/var/lib/scagent-wg:ro") {
		t.Errorf("core volumes = %v, want wgkeys mounted :ro", core.Volumes)
	}
	if !contains(core.Volumes, "wgpeers:/etc/scagent-wg/peers.d") {
		t.Errorf("core volumes = %v, want wgpeers writable", core.Volumes)
	}

	// Both named volumes declared.
	if _, ok := cf.Volumes["wgkeys"]; !ok {
		t.Error("missing wgkeys volume")
	}
	if _, ok := cf.Volumes["wgpeers"]; !ok {
		t.Error("missing wgpeers volume")
	}
}

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}
