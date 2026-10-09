// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/capacity"
	"github.com/RestlessDev/simple-container-agent/internal/quota"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

type stepPressure struct{ p capacity.Pressure }

func (s *stepPressure) DiskPressure(context.Context) (capacity.Pressure, error) { return s.p, nil }

type pctProbe struct{}

func (pctProbe) FreePercent(context.Context) (float64, error) { return 7.5, nil }

type countPrune struct{ n int }

func (c *countPrune) PruneImages(context.Context) (int64, error) { c.n++; return 1024, nil }

// guide §14.4: entering disk pressure emits host.disk_low once per
// episode (and once more on escalation to critical) and prunes images.
func TestDiskWatcher_EmitsOncePerEpisodeAndPrunes(t *testing.T) {
	st := testutil.TempStore(t)
	sp := &stepPressure{}
	pr := &countPrune{}
	w := &diskWatcher{ledger: sp, probe: pctProbe{}, pruner: pr, st: st, clk: sys.RealClock{}, log: slog.New(slog.DiscardHandler)}
	ctx := context.Background()
	for _, p := range []capacity.Pressure{capacity.PressureNone, capacity.PressureLow, capacity.PressureLow,
		capacity.PressureCritical, capacity.PressureNone, capacity.PressureLow} {
		sp.p = p
		w.check(ctx)
	}
	evs, err := st.EventsSince(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range evs {
		if e.Type == apitypes.EventHostDiskLow {
			n++
		}
	}
	if n != 3 || pr.n != 3 {
		t.Fatalf("host.disk_low events = %d, prunes = %d; want 3 and 3 (low, critical, low again)", n, pr.n)
	}
}

type fakeProjects struct{ used map[string]int64 }

func (f *fakeProjects) DeploymentProjects(_ context.Context, depID string) ([]quota.ProjectUsage, error) {
	if depID != "web" {
		return nil, nil
	}
	return []quota.ProjectUsage{
		{DeploymentID: "web", ResourceKey: "volume:pg-data", UsedBytes: f.used["pg-data"], HardBytes: 100},
		{DeploymentID: "web", ResourceKey: "stack", UsedBytes: f.used["stack"], HardBytes: 1000},
	}, nil
}

type recStopper struct{ ids []string }

func (r *recStopper) Stop(_ context.Context, id, _ string, _ int) (apitypes.Operation, error) {
	r.ids = append(r.ids, id)
	return apitypes.Operation{}, nil
}

func addDeployment(t *testing.T, st *state.Store, id string) {
	t.Helper()
	if err := st.CreateDeployment(context.Background(), state.Deployment{
		ID: id, State: apitypes.StateRunning, Desired: apitypes.StateRunning, IDMapIndex: -1,
	}); err != nil {
		t.Fatal(err)
	}
}

func countEvents(t *testing.T, st *state.Store, typ string) []state.Event {
	t.Helper()
	evs, err := st.EventsSince(context.Background(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var out []state.Event
	for _, e := range evs {
		if e.Type == typ {
			out = append(out, e)
		}
	}
	return out
}

func TestDiskWatcher_QuotaExceededOncePerEpisode(t *testing.T) {
	st := testutil.TempStore(t)
	addDeployment(t, st, "web")
	fp := &fakeProjects{used: map[string]int64{}}
	w := &diskWatcher{ledger: &stepPressure{}, probe: pctProbe{}, st: st, clk: sys.RealClock{},
		log: slog.New(slog.DiscardHandler), quotas: fp}
	ctx := context.Background()
	for _, used := range []int64{50, 99, 100, 95, 80, 99} { // full, stays, re-arm at 80, full again
		fp.used["pg-data"] = used
		w.check(ctx)
	}
	evs := countEvents(t, st, apitypes.EventQuotaExceeded)
	if len(evs) != 2 {
		t.Fatalf("quota.exceeded events = %d, want 2", len(evs))
	}
	var data map[string]any
	if err := json.Unmarshal(evs[0].DataJSON, &data); err != nil {
		t.Fatal(err)
	}
	if evs[0].DeploymentID != "web" || data["scope"] != "volume" || data["volume"] != "pg-data" ||
		data["quota_bytes"] != float64(100) || data["used_bytes"] != float64(99) {
		t.Fatalf("event = %s %s", evs[0].DeploymentID, evs[0].DataJSON)
	}
}

func TestDiskWatcher_StopLargestOnCritical(t *testing.T) {
	st := testutil.TempStore(t)
	for _, id := range []string{"small", "big", "mid"} {
		addDeployment(t, st, id)
	}
	sizes := map[string]int64{"small": 10, "big": 900, "mid": 300}
	stop := &recStopper{}
	sp := &stepPressure{}
	w := &diskWatcher{ledger: sp, probe: pctProbe{}, st: st, clk: sys.RealClock{}, log: slog.New(slog.DiscardHandler),
		stopLargest: true, stopper: stop,
		sizer: func(_ context.Context, id string) (int64, error) { return sizes[id], nil }}
	ctx := context.Background()
	for _, p := range []capacity.Pressure{capacity.PressureLow, capacity.PressureCritical, capacity.PressureCritical} {
		sp.p = p
		w.check(ctx)
	}
	if len(stop.ids) != 1 || stop.ids[0] != "big" {
		t.Fatalf("stopped = %v, want [big] once per critical episode", stop.ids)
	}
	evs := countEvents(t, st, apitypes.EventHostDiskLow)
	if len(evs) != 2 || !strings.Contains(string(evs[1].DataJSON), `"stopped_deployment_id":"big"`) {
		t.Fatalf("host.disk_low events = %d, last = %s", len(evs), evs[len(evs)-1].DataJSON)
	}
	// Without the policy nothing is stopped.
	w2 := &diskWatcher{ledger: &stepPressure{p: capacity.PressureCritical}, probe: pctProbe{}, st: st, clk: sys.RealClock{},
		log: slog.New(slog.DiscardHandler), stopper: stop, sizer: w.sizer}
	w2.check(ctx)
	if len(stop.ids) != 1 {
		t.Fatalf("stopped without policy: %v", stop.ids)
	}
}
