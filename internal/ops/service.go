// SPDX-License-Identifier: Apache-2.0

package ops

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// DefaultRetention is how long finished operations are kept (guide §9.3:
// at least 24 h).
const DefaultRetention = 48 * time.Hour

// MaxWait caps the ?wait=true duration (guide §9.3).
const MaxWait = 120 * time.Second

// resultCap bounds the stored result JSON. Post-deploy output is
// capped at 64 KiB per stream (guide §11.2), so the result must be
// able to carry both streams plus the deployment object.
const resultCap = 256 << 10

// Service wraps the state store's operations table.
type Service struct {
	Store *state.Store
	Clock sys.Clock
	Rand  io.Reader
}

// Start creates a new operation in state pending with the given steps
// pre-registered as pending. kind must be one of the apitypes.Op*
// constants. depID is empty for agent-level operations.
func (s *Service) Start(ctx context.Context, depID, kind string, steps ...string) (apitypes.Operation, error) {
	if !isKnownKind(kind) {
		return apitypes.Operation{}, fmt.Errorf("ops: unknown operation kind %q", kind)
	}
	id, err := s.newID()
	if err != nil {
		return apitypes.Operation{}, err
	}
	now := s.Clock.Now().UTC()
	opSteps := make([]apitypes.OpStep, 0, len(steps))
	for _, name := range steps {
		opSteps = append(opSteps, apitypes.OpStep{Name: name, State: apitypes.OpPending})
	}
	progress, err := json.Marshal(opSteps)
	if err != nil {
		return apitypes.Operation{}, err
	}
	op := apitypes.Operation{
		ID:           id,
		Kind:         kind,
		DeploymentID: depID,
		State:        apitypes.OpPending,
		CreatedAt:    now,
		UpdatedAt:    now,
		Steps:        opSteps,
		Result:       json.RawMessage("null"),
	}
	if err := s.Store.CreateOperation(ctx, state.Operation{
		ID:           id,
		DeploymentID: depID,
		Kind:         kind,
		State:        apitypes.OpPending,
		ProgressJSON: progress,
		ResultJSON:   []byte("null"),
		ErrorJSON:    []byte("null"),
	}); err != nil {
		return apitypes.Operation{}, err
	}
	return op, nil
}

// InFlight returns the id of a pending or running operation for depID, if
// any. Handlers and the engine use it to answer 409 operation_in_progress
// with details.operation_id.
func (s *Service) InFlight(ctx context.Context, depID string) (opID string, ok bool, err error) {
	ops, err := s.Store.ListOperations(ctx, depID)
	if err != nil {
		return "", false, err
	}
	for _, op := range ops {
		if op.State == apitypes.OpPending || op.State == apitypes.OpRunning {
			return op.ID, true, nil
		}
	}
	return "", false, nil
}

// InFlightKind returns the id of a pending or running operation of the
// given kind on any deployment, if any.
func (s *Service) InFlightKind(ctx context.Context, kind string) (opID string, ok bool, err error) {
	unfinished, err := s.ListUnfinished(ctx)
	if err != nil {
		return "", false, err
	}
	for _, op := range unfinished {
		if op.Kind == kind {
			return op.ID, true, nil
		}
	}
	return "", false, nil
}

// ErrInterrupted is the error of an operation cut off by an agent stop.
func ErrInterrupted() error {
	return apierr.NewCode(apierr.Internal, "the agent stopped before the operation finished").
		WithDetails("interrupted", true)
}

// FailInterrupted fails every pending or running operation and returns
// them. Operations run inside the agent process, so at startup, before
// anything new can start, an unfinished one belongs to a process that is
// gone and will never finish (killed, crashed, or power lost).
func (s *Service) FailInterrupted(ctx context.Context) ([]apitypes.Operation, error) {
	unfinished, err := s.ListUnfinished(ctx)
	if err != nil {
		return nil, err
	}
	for i, op := range unfinished {
		if err := s.Fail(ctx, op.ID, ErrInterrupted()); err != nil {
			return unfinished[:i], err
		}
	}
	return unfinished, nil
}

// ListUnfinished returns every pending or running operation.
func (s *Service) ListUnfinished(ctx context.Context) ([]apitypes.Operation, error) {
	ops, err := s.Store.ListOperations(ctx, "")
	if err != nil {
		return nil, err
	}
	var out []apitypes.Operation
	for _, op := range ops {
		if op.State == apitypes.OpPending || op.State == apitypes.OpRunning {
			out = append(out, toAPI(op))
		}
	}
	return out, nil
}

// Prune deletes finished operations older than the retention and returns
// how many were removed. Unfinished operations are never pruned.
func (s *Service) Prune(ctx context.Context, olderThan time.Duration) (int, error) {
	cutoff := s.Clock.Now().Add(-olderThan)
	return s.Store.PruneFinishedOperations(ctx, cutoff)
}

// Step updates one step of the operation. The first step that becomes
// running moves the operation from pending to running; a step that
// becomes succeeded or failed gets finished_at. Unknown step names are
// appended (names are informative, guide §9.3).
func (s *Service) Step(ctx context.Context, id, name, st, detail string) error {
	return s.Store.UpdateOperation(ctx, id, func(op *state.Operation) error {
		var steps []apitypes.OpStep
		if err := json.Unmarshal(op.ProgressJSON, &steps); err != nil {
			return err
		}
		now := s.Clock.Now().UTC()
		idx := -1
		for i := range steps {
			if steps[i].Name == name {
				idx = i
				break
			}
		}
		if idx < 0 {
			steps = append(steps, apitypes.OpStep{Name: name})
			idx = len(steps) - 1
		}
		steps[idx].State = st
		steps[idx].Detail = detail
		if st == apitypes.OpRunning && steps[idx].StartedAt == nil {
			steps[idx].StartedAt = &now
		}
		if st == apitypes.OpSucceeded || st == apitypes.OpFailed {
			steps[idx].FinishedAt = &now
		}
		progress, err := json.Marshal(steps)
		if err != nil {
			return err
		}
		op.ProgressJSON = progress
		if op.State == apitypes.OpPending && st == apitypes.OpRunning {
			op.State = apitypes.OpRunning
		}
		return nil
	})
}

// Succeed marks the operation succeeded and stores the kind-specific
// result, capped at 64 KiB. Like Fail and FailWithResult it is recorded
// even when ctx is already cancelled: the work is over either way, and an
// operation left "running" by a shutdown would block later ones.
func (s *Service) Succeed(ctx context.Context, id string, result any) error {
	ctx = context.WithoutCancel(ctx)
	b, err := json.Marshal(result)
	if err != nil {
		return err
	}
	if len(b) > resultCap {
		b = b[:resultCap]
	}
	var depID string
	err = s.Store.UpdateOperation(ctx, id, func(op *state.Operation) error {
		depID = op.DeploymentID
		op.State = apitypes.OpSucceeded
		op.ResultJSON = b
		op.ErrorJSON = []byte("null")
		return nil
	})
	if err != nil {
		return err
	}
	s.emitFinished(ctx, depID, id, apitypes.OpSucceeded)
	return nil
}

// Fail marks the operation failed and stores the canonical apierr
// code/message/details — never the raw cause text of an unknown error.
func (s *Service) Fail(ctx context.Context, id string, err error) error {
	ctx = context.WithoutCancel(ctx)
	ae := apierr.From(err)
	detail := apitypes.ErrorDetail{Code: ae.Code, Message: ae.Message, Details: ae.Details}
	b, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	var depID string
	err = s.Store.UpdateOperation(ctx, id, func(op *state.Operation) error {
		depID = op.DeploymentID
		op.State = apitypes.OpFailed
		op.ResultJSON = []byte("null")
		op.ErrorJSON = b
		return nil
	})
	if err != nil {
		return err
	}
	s.emitFinished(ctx, depID, id, apitypes.OpFailed)
	return nil
}

// FailWithResult marks the operation failed with a kind-specific
// result (guide §11.5: a rolled-back update carries
// {"rolled_back":true}).
func (s *Service) FailWithResult(ctx context.Context, id string, err error, result any) error {
	ctx = context.WithoutCancel(ctx)
	ae := apierr.From(err)
	detail := apitypes.ErrorDetail{Code: ae.Code, Message: ae.Message, Details: ae.Details}
	b, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	rb, err := json.Marshal(result)
	if err != nil {
		return err
	}
	if len(rb) > resultCap {
		rb = rb[:resultCap]
	}
	var depID string
	err = s.Store.UpdateOperation(ctx, id, func(op *state.Operation) error {
		depID = op.DeploymentID
		op.State = apitypes.OpFailed
		op.ResultJSON = rb
		op.ErrorJSON = b
		return nil
	})
	if err != nil {
		return err
	}
	s.emitFinished(ctx, depID, id, apitypes.OpFailed)
	return nil
}

// emitFinished appends the operation.finished event (guide §15.3:
// data.operation_id, data.state). Events are best-effort; the
// operation row is the source of truth.
func (s *Service) emitFinished(ctx context.Context, depID, opID, st string) {
	data, err := json.Marshal(map[string]any{"operation_id": opID, "state": st})
	if err != nil {
		return
	}
	if _, err := s.Store.AppendEvent(ctx, state.Event{
		Type:         apitypes.EventOperationFinished,
		DeploymentID: depID,
		DataJSON:     data,
	}); err != nil {
		return
	}
}

// Get returns the operation with id, or state.ErrNotFound.
func (s *Service) Get(ctx context.Context, id string) (apitypes.Operation, error) {
	op, err := s.Store.GetOperation(ctx, id)
	if err != nil {
		return apitypes.Operation{}, err
	}
	return toAPI(op), nil
}

// Wait polls the operation until it finishes, ctx is cancelled, or max
// elapses (capped at MaxWait). done is true only when the operation
// reached succeeded or failed.
func (s *Service) Wait(ctx context.Context, id string, max time.Duration) (op apitypes.Operation, done bool, err error) {
	if max > MaxWait {
		max = MaxWait
	}
	ticker := s.Clock.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	deadline := s.Clock.Now().Add(max)
	for {
		op, err = s.Get(ctx, id)
		if err != nil {
			return op, false, err
		}
		if op.State == apitypes.OpSucceeded || op.State == apitypes.OpFailed {
			return op, true, nil
		}
		select {
		case <-ctx.Done():
			return op, false, ctx.Err()
		case <-ticker.C():
		}
		if !s.Clock.Now().Before(deadline) {
			return op, false, nil
		}
	}
}

// newID returns "op_" + 12 random bytes hex (24 hex chars, guide §9.3).
func (s *Service) newID() (string, error) {
	b := make([]byte, 12)
	if _, err := io.ReadFull(s.Rand, b); err != nil {
		return "", err
	}
	return "op_" + hex.EncodeToString(b), nil
}

// toAPI converts a state row to the API operation.
func toAPI(op state.Operation) apitypes.Operation {
	out := apitypes.Operation{
		ID:           op.ID,
		Kind:         op.Kind,
		DeploymentID: op.DeploymentID,
		State:        op.State,
		CreatedAt:    op.CreatedAt,
		UpdatedAt:    op.UpdatedAt,
		Result:       json.RawMessage(op.ResultJSON),
	}
	if len(op.ProgressJSON) > 0 {
		_ = json.Unmarshal(op.ProgressJSON, &out.Steps)
	}
	if len(op.ErrorJSON) > 0 && string(op.ErrorJSON) != "null" {
		var ed apitypes.ErrorDetail
		if json.Unmarshal(op.ErrorJSON, &ed) == nil {
			out.Error = &ed
		}
	}
	return out
}

// isKnownKind reports whether kind is one of the apitypes.Op* constants.
func isKnownKind(kind string) bool {
	switch kind {
	case apitypes.OpDeploymentCreate, apitypes.OpDeploymentUpdate, apitypes.OpDeploymentPatch,
		apitypes.OpDeploymentRedeploy, apitypes.OpDeploymentStart, apitypes.OpDeploymentStop,
		apitypes.OpDeploymentRestart, apitypes.OpDeploymentDelete, apitypes.OpDeploymentExec,
		apitypes.OpDeploymentRestore, apitypes.OpBackupCreate, apitypes.OpBackupVerify, apitypes.OpBackupDelete,
		apitypes.OpAgentUpgrade, apitypes.OpAgentDecommission:
		return true
	}
	return false
}
