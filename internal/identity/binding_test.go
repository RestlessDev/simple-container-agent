// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
)

func TestBinding_Roundtrip(t *testing.T) {
	dir := t.TempDir()
	cur := HostIDs{MachineID: "bc020a35b7f9cb1382e7b534c68e3c53", InstanceID: "i-0abc123def456"}
	if err := WriteBinding(dir, cur, testClock()); err != nil {
		t.Fatalf("WriteBinding: %v", err)
	}
	if err := CheckBinding(dir, cur); err != nil {
		t.Fatalf("CheckBinding: %v", err)
	}
}

func TestBinding_MachineIDChangeIsClone(t *testing.T) {
	dir := t.TempDir()
	if err := WriteBinding(dir, HostIDs{MachineID: "aaa", InstanceID: "i-1"}, testClock()); err != nil {
		t.Fatalf("WriteBinding: %v", err)
	}
	if err := CheckBinding(dir, HostIDs{MachineID: "bbb", InstanceID: "i-1"}); !errors.Is(err, ErrClone) {
		t.Fatalf("got %v, want ErrClone", err)
	}
}

func TestBinding_InstanceIDChangeIsClone(t *testing.T) {
	dir := t.TempDir()
	if err := WriteBinding(dir, HostIDs{MachineID: "aaa", InstanceID: "i-1"}, testClock()); err != nil {
		t.Fatalf("WriteBinding: %v", err)
	}
	if err := CheckBinding(dir, HostIDs{MachineID: "aaa", InstanceID: "i-2"}); !errors.Is(err, ErrClone) {
		t.Fatalf("got %v, want ErrClone", err)
	}
}

func TestBinding_EmptyInstanceIDIsIgnored(t *testing.T) {
	dir := t.TempDir()
	// A provider without cloud-init records an empty instance id; a later
	// run on a provider with one must not be treated as a clone.
	if err := WriteBinding(dir, HostIDs{MachineID: "aaa", InstanceID: ""}, testClock()); err != nil {
		t.Fatalf("WriteBinding: %v", err)
	}
	if err := CheckBinding(dir, HostIDs{MachineID: "aaa", InstanceID: "i-1"}); err != nil {
		t.Fatalf("got %v, want nil", err)
	}
}

func TestBinding_MissingBindingFileMeansFirstRun(t *testing.T) {
	dir := t.TempDir()
	if err := CheckBinding(dir, HostIDs{MachineID: "aaa", InstanceID: "i-1"}); err != nil {
		t.Fatalf("first run: got %v, want nil", err)
	}
	if err := WriteBinding(dir, HostIDs{MachineID: "aaa", InstanceID: "i-1"}, testClock()); err != nil {
		t.Fatalf("WriteBinding: %v", err)
	}
	if err := CheckBinding(dir, HostIDs{MachineID: "aaa", InstanceID: "i-1"}); err != nil {
		t.Fatalf("after write: got %v, want nil", err)
	}
}

func TestBinding_RecordsCreatedAt(t *testing.T) {
	dir := t.TempDir()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 12, 30, 0, 0, time.UTC))
	if err := WriteBinding(dir, HostIDs{MachineID: "aaa", InstanceID: "i-1"}, clk); err != nil {
		t.Fatalf("WriteBinding: %v", err)
	}
	// #nosec G304 -- fixed test path.
	b, err := os.ReadFile(filepath.Join(dir, "binding.json"))
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !strings.Contains(string(b), `"created_at": "2026-09-21T12:30:00Z"`) {
		t.Fatalf("binding.json missing created_at: %s", b)
	}
}

func TestRealIDSource_ReadsPaths(t *testing.T) {
	dir := t.TempDir()
	machinePath := filepath.Join(dir, "machine-id")
	instancePath := filepath.Join(dir, "instance-id")
	if err := os.WriteFile(machinePath, []byte("bc020a35b7f9cb1382e7b534c68e3c53\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := os.WriteFile(instancePath, []byte("i-0abc123def456\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	src := RealIDSource{MachineIDPath: machinePath, InstanceIDPath: instancePath}
	ids, err := src.Read()
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if ids.MachineID != "bc020a35b7f9cb1382e7b534c68e3c53" {
		t.Fatalf("machine id: got %q", ids.MachineID)
	}
	if ids.InstanceID != "i-0abc123def456" {
		t.Fatalf("instance id: got %q", ids.InstanceID)
	}
}

func TestRealIDSource_MissingInstanceFileIsEmpty(t *testing.T) {
	dir := t.TempDir()
	machinePath := filepath.Join(dir, "machine-id")
	if err := os.WriteFile(machinePath, []byte("bc020a35b7f9cb1382e7b534c68e3c53"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	src := RealIDSource{MachineIDPath: machinePath, InstanceIDPath: filepath.Join(dir, "missing")}
	ids, err := src.Read()
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if ids.InstanceID != "" {
		t.Fatalf("instance id: got %q, want empty", ids.InstanceID)
	}
}

func TestRealIDSource_MissingMachineFileIsError(t *testing.T) {
	src := RealIDSource{MachineIDPath: filepath.Join(t.TempDir(), "missing"), InstanceIDPath: filepath.Join(t.TempDir(), "missing")}
	if _, err := src.Read(); err == nil {
		t.Fatalf("expected error for missing machine-id")
	}
}
