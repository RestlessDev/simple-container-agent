// SPDX-License-Identifier: Apache-2.0

package push

import (
	"context"
	"errors"
	"math"
	"net/http"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

type noRandomness struct{}

func (noRandomness) Read([]byte) (int, error) { return 0, errors.New("no randomness") }

// A batch that cannot be sent waits for its next try, longer each time.
func TestPusher_BackoffGrowsToItsLimit(t *testing.T) {
	status := http.StatusBadGateway
	p, clk, _, _ := newPusher(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) })
	ctx := context.Background()
	p.tick(ctx)
	if len(p.queue) != 1 || p.queue[0].backoff != minBackoff {
		t.Fatalf("queue = %+v", p.queue)
	}
	for range 12 {
		clk.Advance(maxBackoff)
		p.tick(ctx)
	}
	if got := p.queue[0].backoff; got != maxBackoff {
		t.Errorf("backoff = %v, want %v", got, maxBackoff)
	}
	p.tick(ctx) // at the same time: nothing is due
	if got := p.queue[0].next; !got.Equal(clk.Now().Add(maxBackoff)) {
		t.Errorf("next try = %v", got)
	}
	status = http.StatusOK
	clk.Advance(maxBackoff)
	p.tick(ctx)
	if len(p.queue) != 0 {
		t.Errorf("%d batches left", len(p.queue))
	}
}

func TestPusher_CannotSend(t *testing.T) {
	p, _, _, _ := newPusher(t, func(http.ResponseWriter, *http.Request) { t.Error("a request was sent") })
	ctx := context.Background()
	bad := "http://%zz"
	good := p.MetricsURL
	p.MetricsURL = func() *string { return &bad }
	p.tick(ctx)
	p.MetricsURL = good
	p.Signer.Rnd = noRandomness{}
	p.tick(ctx)
	if len(p.queue) != 2 {
		t.Errorf("%d batches wait, want 2", len(p.queue))
	}
	// A sample that JSON cannot hold is left out for good.
	p.queue = nil
	p.Host = func() (apitypes.HostSample, bool) {
		return apitypes.HostSample{CPU: apitypes.HostCPU{Percent: math.NaN()}}, true
	}
	p.tick(ctx)
	if len(p.queue) != 0 {
		t.Error("a batch without a body waits")
	}
}

func TestPusher_RunDefaults(t *testing.T) {
	p, _, _, _ := newPusher(t, nil)
	p.Interval, p.Log = 0, nil
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p.Run(ctx)
	if p.Interval != 30*time.Second || p.Log == nil {
		t.Errorf("interval = %v, log = %v", p.Interval, p.Log)
	}
}
