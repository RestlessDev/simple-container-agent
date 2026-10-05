// SPDX-License-Identifier: Apache-2.0

package register

import (
	"context"
	"errors"

	"github.com/RestlessDev/simple-container-agent/internal/identity"
	"github.com/RestlessDev/simple-container-agent/internal/state"
)

// ErrIdentityMismatch is returned by CheckHost when the host ids differ
// from the ones recorded at registration (a cloned VM): the agent must
// refuse to start and never re-register on its own.
var ErrIdentityMismatch = errors.New("register: host identity changed since registration (identity_mismatch); re-bootstrap with a fresh setup code on a wiped VM")

// IdentityStore persists the registration result and checks clone
// safety on every start.
type IdentityStore struct {
	st *state.Store
}

// NewIdentityStore wraps a state store.
func NewIdentityStore(st *state.Store) *IdentityStore {
	return &IdentityStore{st: st}
}

// Get returns the stored identity, or (zero, false, nil) when the agent
// is not registered.
func (s *IdentityStore) Get(ctx context.Context) (state.Identity, bool, error) {
	return s.st.GetIdentity(ctx)
}

// Set stores the registration result.
func (s *IdentityStore) Set(ctx context.Context, id state.Identity) error {
	return s.st.SetIdentity(ctx, id)
}

// CheckHost compares the current host ids with the ones recorded at
// registration. A changed machine id, or a changed non-empty cloud
// instance id, is ErrIdentityMismatch. An agent that was registered
// without a cloud instance id and now has one is also refused (the VM
// was cloned onto a provider). Not registered yet is fine.
func (s *IdentityStore) CheckHost(ctx context.Context, src identity.IDSource) error {
	rec, ok, err := s.st.GetIdentity(ctx)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	cur, err := src.Read()
	if err != nil {
		return err
	}
	if rec.MachineID != cur.MachineID {
		return ErrIdentityMismatch
	}
	if rec.CloudInstanceID != "" && cur.InstanceID != "" && rec.CloudInstanceID != cur.InstanceID {
		return ErrIdentityMismatch
	}
	if rec.CloudInstanceID == "" && cur.InstanceID != "" {
		return ErrIdentityMismatch
	}
	return nil
}

// Delete removes the registration row (decommission, guide §10.8).
func (s *IdentityStore) Delete(ctx context.Context) error {
	return s.st.DeleteIdentity(ctx)
}
