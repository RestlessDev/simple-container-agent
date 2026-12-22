// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"errors"
	"testing"
)

func TestIDMapRunsAllocateAroundExistingBlocks(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	mk := func(id string, blocks int) Deployment {
		if err := s.CreateDeployment(ctx, Deployment{ID: id, State: "running", Desired: "running", IDMapIndex: -1, IDMapBlocks: blocks}); err != nil {
			t.Fatalf("create %s: %v", id, err)
		}
		d, err := s.GetDeployment(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	a := mk("a", 1) // 0
	b := mk("b", 1) // 1
	n := mk("n", 5) // 2..6
	c := mk("c", 1) // 7
	if a.IDMapIndex != 0 || b.IDMapIndex != 1 || n.IDMapIndex != 2 || n.IDMapBlocks != 5 || c.IDMapIndex != 7 {
		t.Fatalf("indexes a=%d b=%d n=%d/%d c=%d", a.IDMapIndex, b.IDMapIndex, n.IDMapIndex, n.IDMapBlocks, c.IDMapIndex)
	}
	// A hole of one block (b deleted) is too small for a nested run but
	// fits a plain deployment.
	if err := s.DeleteDeployment(ctx, "b"); err != nil {
		t.Fatal(err)
	}
	if n2 := mk("n2", 5); n2.IDMapIndex != 8 {
		t.Fatalf("n2 = %d, want 8 (the 1-block hole at 1 is too small)", n2.IDMapIndex)
	}
	if d := mk("d", 1); d.IDMapIndex != 1 {
		t.Fatalf("d = %d, want the hole at 1", d.IDMapIndex)
	}
	// Growing in place works only when the following blocks are free.
	if err := s.GrowIDMap(ctx, "d", 5); !errors.Is(err, ErrConflict) {
		t.Fatalf("grow d into n's range: %v, want ErrConflict", err)
	}
	last := mk("last", 1) // 13
	if err := s.GrowIDMap(ctx, "last", 5); err != nil {
		t.Fatalf("grow last: %v", err)
	}
	if g, _ := s.GetDeployment(ctx, "last"); g.IDMapIndex != last.IDMapIndex || g.IDMapBlocks != 5 {
		t.Fatalf("grown = %d/%d", g.IDMapIndex, g.IDMapBlocks)
	}
}

func TestIDMapExhausted(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.CreateDeployment(ctx, Deployment{ID: "x", State: "running", Desired: "running", IDMapIndex: MaxIDMapIndex - 1}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateDeployment(ctx, Deployment{ID: "big", State: "running", Desired: "running", IDMapIndex: -1, IDMapBlocks: MaxIDMapIndex}); !errors.Is(err, ErrIDMapExhausted) {
		t.Fatalf("err = %v, want ErrIDMapExhausted", err)
	}
}
