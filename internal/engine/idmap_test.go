// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"testing"
)

// TestEngine_WiresPerDeploymentIDMapIntoContainerSpecs pins the A1
// wiring: every service container of a deployment carries the
// deployment's own userns map, and consecutive allocations get
// consecutive 65536-uid slots starting at 1_000_000.
func TestEngine_WiresPerDeploymentIDMapIntoContainerSpecs(t *testing.T) {
	env := newTestEngine(t)
	ctx := context.Background()

	if op, err := env.e.Create(ctx, happyReq()); err != nil {
		t.Fatalf("create app-1: %v", err)
	} else {
		waitForOpAdvancing(t, env, op.ID)
	}
	for _, svc := range []string{"scagent-app-1-web-1", "scagent-app-1-db-1"} {
		spec, ok := env.fake.SpecFor(svc)
		if !ok {
			t.Fatalf("spec for %s not found", svc)
		}
		if spec.IDMap != IDMapForIndex(0) {
			t.Fatalf("%s IDMap = %+v, want %+v (first slot)", svc, spec.IDMap, IDMapForIndex(0))
		}
	}

	req := happyReq()
	req.DeploymentID = "app-2"
	if op, err := env.e.Create(ctx, req); err != nil {
		t.Fatalf("create app-2: %v", err)
	} else {
		waitForOpAdvancing(t, env, op.ID)
	}
	spec, ok := env.fake.SpecFor("scagent-app-2-web-1")
	if !ok {
		t.Fatalf("spec for scagent-app-2-web-1 not found")
	}
	if spec.IDMap != IDMapForIndex(1) {
		t.Fatalf("app-2-web IDMap = %+v, want %+v (second slot)", spec.IDMap, IDMapForIndex(1))
	}
}

// TestEngine_HostBaseForIndex pins the A1 formula, and holds the
// skeleton path too: the index the store allocates becomes the base
// the restorer must untar the volume data onto.
func TestEngine_HostBaseForIndex(t *testing.T) {
	if got, want := HostBaseForIndex(0), 1_000_000; got != want {
		t.Fatalf("HostBaseForIndex(0) = %d, want %d", got, want)
	}
	if got, want := HostBaseForIndex(1), 1_065_536; got != want {
		t.Fatalf("HostBaseForIndex(1) = %d, want %d", got, want)
	}
	if got := HostBaseForIndex(-1); got != 0 {
		t.Fatalf("HostBaseForIndex(-1) = %d, want 0 (no shift)", got)
	}
	if m := IDMapForIndex(1); m.Size != idMapSize {
		t.Fatalf("IDMapForIndex(1).Size = %d, want %d", m.Size, idMapSize)
	}
}
