// SPDX-License-Identifier: Apache-2.0

package quota

import (
	"context"
	"sort"
	"sync"

	"github.com/RestlessDev/simple-container-agent/code/internal/state"
)

// FakeProjectStore is an in-memory ProjectStore for tests.
type FakeProjectStore struct {
	mu   sync.Mutex
	rows map[int]state.QuotaProject
}

// NewFakeProjectStore returns an empty FakeProjectStore.
func NewFakeProjectStore() *FakeProjectStore {
	return &FakeProjectStore{rows: make(map[int]state.QuotaProject)}
}

// GetQuotaProject implements ProjectStore.
func (f *FakeProjectStore) GetQuotaProject(_ context.Context, depID, resourceKey string) (int, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, p := range f.rows {
		if p.DeploymentID == depID && p.ResourceKey == resourceKey {
			return id, true, nil
		}
	}
	return 0, false, nil
}

// AllocateQuotaProject implements ProjectStore.
func (f *FakeProjectStore) AllocateQuotaProject(_ context.Context, projectID int, depID, resourceKey string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, exists := f.rows[projectID]; exists {
		return state.ErrConflict
	}
	f.rows[projectID] = state.QuotaProject{ProjectID: projectID, DeploymentID: depID, ResourceKey: resourceKey}
	return nil
}

// ListQuotaProjectIDs implements ProjectStore.
func (f *FakeProjectStore) ListQuotaProjectIDs(_ context.Context) ([]int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ids := make([]int, 0, len(f.rows))
	for id := range f.rows {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	return ids, nil
}

// ListQuotaProjectsForDeployment implements ProjectStore.
func (f *FakeProjectStore) ListQuotaProjectsForDeployment(_ context.Context, depID string) ([]state.QuotaProject, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []state.QuotaProject
	for _, p := range f.rows {
		if p.DeploymentID == depID {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ProjectID < out[j].ProjectID })
	return out, nil
}

// DeleteQuotaProjectsForDeployment implements ProjectStore.
func (f *FakeProjectStore) DeleteQuotaProjectsForDeployment(_ context.Context, depID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, p := range f.rows {
		if p.DeploymentID == depID {
			delete(f.rows, id)
		}
	}
	return nil
}
