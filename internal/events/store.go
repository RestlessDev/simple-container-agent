// SPDX-License-Identifier: Apache-2.0

package events

import (
	"context"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// RetentionCount and retentionAge are the events retention: keep about
// 10000 events or 7 days, whichever prunes more (guide §15.3).
const (
	RetentionCount = 10000
	retentionAge   = 7 * 24 * time.Hour
)

// Store persists events in the state database (events table) and runs
// the retention job.
type Store struct {
	st  *state.Store
	clk sys.Clock
}

// NewStore wraps a state store.
func NewStore(st *state.Store, clk sys.Clock) *Store {
	return &Store{st: st, clk: clk}
}

// Append persists one event and returns its sequence number.
func (s *Store) Append(ctx context.Context, e Event) (int64, error) {
	return s.st.AppendEvent(ctx, state.Event{
		TS:           e.Time,
		Type:         e.Type,
		DeploymentID: e.DeploymentID,
		Service:      e.Service,
		DataJSON:     e.Data,
	})
}

// Since returns up to limit events with seq > after, oldest first.
func (s *Store) Since(ctx context.Context, after int64, limit int) ([]apitypes.Event, error) {
	rows, err := s.st.EventsSince(ctx, after, limit)
	if err != nil {
		return nil, err
	}
	out := make([]apitypes.Event, 0, len(rows))
	for _, r := range rows {
		out = append(out, apitypes.Event{
			Seq:          r.Seq,
			Type:         r.Type,
			Time:         r.TS,
			DeploymentID: r.DeploymentID,
			Service:      r.Service,
			Data:         r.DataJSON,
		})
	}
	return out, nil
}

// Prune applies the retention: delete events older than 7 days and
// keep only the newest 10000 (whichever prunes more).
func (s *Store) Prune(ctx context.Context) error {
	if err := s.st.PruneEventsOlderThan(ctx, s.clk.Now().Add(-retentionAge)); err != nil {
		return err
	}
	return s.st.PruneEvents(ctx, RetentionCount)
}
