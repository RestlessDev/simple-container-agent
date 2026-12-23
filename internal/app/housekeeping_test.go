// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/events"
	"github.com/RestlessDev/simple-container-agent/internal/ops"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func TestHousekeeper_DropsOldRowsKeepsOpenOperations(t *testing.T) {
	ctx := context.Background()
	clk := sys.NewFakeClock(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	st := testutil.TempStoreClock(t, clk)
	opsSvc := &ops.Service{Store: st, Clock: clk, Rand: testutil.SeededRand(1)}
	start := func() string {
		op, err := opsSvc.Start(ctx, "", apitypes.OpAgentUpgrade, "x")
		if err != nil {
			t.Fatal(err)
		}
		return op.ID
	}
	old, open := start(), start()
	if err := opsSvc.Succeed(ctx, old, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendEvent(ctx, state.Event{Type: "old"}); err != nil {
		t.Fatal(err)
	}
	clk.Advance(8 * 24 * time.Hour)
	recent := start()
	if err := opsSvc.Succeed(ctx, recent, nil); err != nil {
		t.Fatal(err)
	}
	h := &housekeeper{events: events.NewStore(st, clk), ops: opsSvc, idempotency: st, clk: clk,
		log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	h.sweep(ctx)
	if _, err := opsSvc.Get(ctx, old); err == nil {
		t.Fatal("an 8 day old finished operation was kept")
	}
	for _, id := range []string{open, recent} {
		if _, err := opsSvc.Get(ctx, id); err != nil {
			t.Fatalf("operation %s: %v", id, err)
		}
	}
	evs, err := st.EventsSince(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range evs {
		if e.Type == "old" {
			t.Fatal("an 8 day old event was kept")
		}
	}
}

type failingPrune struct{}

func (failingPrune) Prune(context.Context) error { return errors.New("events failed") }

type failingOpsPrune struct{}

func (failingOpsPrune) Prune(context.Context, time.Duration) (int, error) {
	return 0, errors.New("operations failed")
}

type failingIdempotency struct{ done chan struct{} }

func (f failingIdempotency) IdempotencyPrune(context.Context, time.Time) (int, error) {
	f.done <- struct{}{}
	return 0, errors.New("idempotency failed")
}

// One table that cannot be pruned does not keep the others from it, and
// the next hour tries again.
func TestHousekeeper_RunCarriesOnAfterFailures(t *testing.T) {
	clk := sys.NewFakeClock(time.Unix(0, 0))
	var logged strings.Builder
	done := make(chan struct{})
	h := &housekeeper{events: failingPrune{}, ops: failingOpsPrune{}, idempotency: failingIdempotency{done}, clk: clk,
		log: slog.New(slog.NewTextHandler(&logged, nil))}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { h.Run(ctx); close(stopped) }()
	<-done
	for swept := false; !swept; {
		clk.Advance(time.Hour)
		select {
		case <-done:
			swept = true
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	<-stopped
	for _, want := range []string{"events failed", "operations failed", "idempotency failed"} {
		if strings.Count(logged.String(), want) != 2 {
			t.Errorf("%q is not logged twice:\n%s", want, logged.String())
		}
	}
}
