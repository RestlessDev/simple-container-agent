// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/RestlessDev/simple-container-agent/pkg/cpkit"
)

// A restarted fake CP still knows its agents, as a real one does.
func TestMemStore_SurvivesRestart(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "agents.json")
	open := func() *memStore {
		t.Helper()
		s, err := openStore(path)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	for _, id := range []string{"a", "b"} {
		if err := s.Put(ctx, cpkit.AgentRecord{AgentID: id, MachineID: "m-" + id, SignKey: []byte("key-" + id)}); err != nil {
			t.Fatal(err)
		}
	}
	s.delete("b")

	s = open()
	rec, ok, _ := s.GetByMachineID(ctx, "m-a")
	if !ok || rec.AgentID != "a" || string(rec.SignKey) != "key-a" {
		t.Fatalf("after a restart: %+v, %v", rec, ok)
	}
	if _, ok, _ := s.Get(ctx, "b"); ok {
		t.Fatal("a deleted agent came back")
	}

	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openStore(path); err == nil {
		t.Fatal("a broken file was accepted")
	}
}
