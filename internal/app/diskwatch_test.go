// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"log/slog"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/capacity"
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
