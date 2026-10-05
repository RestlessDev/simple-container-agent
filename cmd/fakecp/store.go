// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"sync"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
	"github.com/RestlessDev/simple-container-agent/pkg/cpkit"
)

// memStore is an in-memory AgentStore + ConfigProvider.
type memStore struct {
	mu      sync.Mutex
	agents  map[string]cpkit.AgentRecord
	byMach  map[string]string // machine_id -> agent_id
	configs map[string]apitypes.SignedBundle
}

func newMemStore() *memStore {
	return &memStore{
		agents:  make(map[string]cpkit.AgentRecord),
		byMach:  make(map[string]string),
		configs: make(map[string]apitypes.SignedBundle),
	}
}

// Get implements cpkit.AgentStore.
func (s *memStore) Get(_ context.Context, agentID string) (cpkit.AgentRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.agents[agentID]
	return rec, ok, nil
}

// GetByMachineID implements cpkit.AgentStore.
func (s *memStore) GetByMachineID(_ context.Context, machineID string) (cpkit.AgentRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	agentID, ok := s.byMach[machineID]
	if !ok {
		return cpkit.AgentRecord{}, false, nil
	}
	rec, ok := s.agents[agentID]
	return rec, ok, nil
}

// Put implements cpkit.AgentStore.
func (s *memStore) Put(_ context.Context, rec cpkit.AgentRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.agents[rec.AgentID] = rec
	s.byMach[rec.MachineID] = rec.AgentID
	return nil
}

// RecordHeartbeat implements cpkit.AgentStore.
func (s *memStore) RecordHeartbeat(_ context.Context, agentID string, hb apitypes.Heartbeat) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.agents[agentID]
	if !ok {
		return nil
	}
	rec.LastHeartbeat = &hb
	s.agents[agentID] = rec
	return nil
}

// Config implements cpkit.ConfigProvider.
func (s *memStore) Config(_ context.Context, agentID string) (apitypes.SignedBundle, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.configs[agentID]
	return b, ok, nil
}

// setConfig stores the signed bundle for agentID.
func (s *memStore) setConfig(agentID string, b apitypes.SignedBundle) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.configs[agentID] = b
}

// list returns all agent records.
func (s *memStore) list() []cpkit.AgentRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]cpkit.AgentRecord, 0, len(s.agents))
	for _, rec := range s.agents {
		out = append(out, rec)
	}
	return out
}

// delete removes an agent and its allocation.
func (s *memStore) delete(agentID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec, ok := s.agents[agentID]; ok {
		delete(s.byMach, rec.MachineID)
	}
	delete(s.agents, agentID)
	delete(s.configs, agentID)
}

// allocStore is an in-memory cpkit.AllocStore.
type allocStore struct {
	mu     sync.Mutex
	allocs map[string]string
}

func newAllocStore() *allocStore {
	return &allocStore{allocs: make(map[string]string)}
}

// Get implements cpkit.AllocStore.
func (s *allocStore) Get(_ context.Context, agentID string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	addr, ok := s.allocs[agentID]
	return addr, ok, nil
}

// Set implements cpkit.AllocStore.
func (s *allocStore) Set(_ context.Context, agentID, addr string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.allocs[agentID] = addr
	return nil
}

// Release implements cpkit.AllocStore.
func (s *allocStore) Release(_ context.Context, agentID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.allocs, agentID)
	return nil
}

// All implements cpkit.AllocStore.
func (s *allocStore) All(_ context.Context) (map[string]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]string, len(s.allocs))
	for k, v := range s.allocs {
		out[k] = v
	}
	return out, nil
}
