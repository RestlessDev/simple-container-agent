// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/fsx"
	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
)

// ErrClone is returned by CheckBinding when the host identity recorded at
// registration differs from the current one (a cloned VM).
var ErrClone = errors.New("identity: host identity changed since registration; re-bootstrap required")

// HostIDs identifies the host VM: the machine id and the cloud instance
// id (empty when the provider has no cloud-init).
type HostIDs struct {
	MachineID  string
	InstanceID string
}

// IDSource reads the current host ids. The real implementation reads
// /etc/machine-id and /var/lib/cloud/data/instance-id; tests use a fake.
type IDSource interface {
	Read() (HostIDs, error)
}

// RealIDSource reads the host ids from the standard Linux locations. The
// paths are fields so tests can point them at temp files.
type RealIDSource struct {
	MachineIDPath  string
	InstanceIDPath string
}

// Read implements IDSource. A missing instance-id file is not an error
// (providers without cloud-init); a missing machine-id file is.
func (s RealIDSource) Read() (HostIDs, error) {
	machinePath := s.MachineIDPath
	if machinePath == "" {
		machinePath = "/etc/machine-id"
	}
	instancePath := s.InstanceIDPath
	if instancePath == "" {
		instancePath = "/var/lib/cloud/data/instance-id"
	}
	var ids HostIDs
	// #nosec G304 -- machinePath is a fixed system path or a test path.
	b, err := os.ReadFile(machinePath)
	if err != nil {
		return ids, err
	}
	ids.MachineID = strings.TrimSpace(string(b))
	// #nosec G304 -- instancePath is a fixed system path or a test path.
	b, err = os.ReadFile(instancePath)
	if err == nil {
		ids.InstanceID = strings.TrimSpace(string(b))
	} else if !errors.Is(err, os.ErrNotExist) {
		return ids, err
	}
	return ids, nil
}

// bindingRecord is the on-disk form of binding.json.
type bindingRecord struct {
	MachineID  string    `json:"machine_id"`
	InstanceID string    `json:"instance_id"`
	CreatedAt  time.Time `json:"created_at"`
}

// CheckBinding returns nil when the recorded host ids match cur, or when
// no binding file exists yet (first run). A changed machine id, or a
// changed non-empty instance id, is ErrClone. An empty recorded instance
// id is ignored (providers without cloud-init).
func CheckBinding(dir string, cur HostIDs) error {
	// #nosec G304 -- dir is the caller-supplied identity directory.
	b, err := os.ReadFile(filepath.Join(dir, "binding.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var rec bindingRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return err
	}
	if rec.MachineID != cur.MachineID {
		return ErrClone
	}
	if rec.InstanceID != "" && cur.InstanceID != "" && rec.InstanceID != cur.InstanceID {
		return ErrClone
	}
	return nil
}

// WriteBinding records the current host ids in binding.json.
func WriteBinding(dir string, cur HostIDs, clk sys.Clock) error {
	rec := bindingRecord{
		MachineID:  cur.MachineID,
		InstanceID: cur.InstanceID,
		CreatedAt:  clk.Now().UTC(),
	}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return fsx.WriteFileAtomic(filepath.Join(dir, "binding.json"), b, 0o600)
}
