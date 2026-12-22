// SPDX-License-Identifier: Apache-2.0

package agentapi

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

type fakeHostRestart struct{ at time.Time }

func (f *fakeHostRestart) Status(context.Context) (apitypes.HostRestart, error) {
	return apitypes.HostRestart{State: apitypes.HostRestartNotNeeded, Reasons: []string{}}, nil
}

func (f *fakeHostRestart) Schedule(_ context.Context, at time.Time) (apitypes.HostRestart, error) {
	f.at = at
	return apitypes.HostRestart{State: apitypes.HostRestartScheduled, Reasons: []string{}, ScheduledAt: &at}, nil
}

func TestHostRestart_ReadAndMove(t *testing.T) {
	const path = "/v1/agent/host-restart"
	env := newTestEnv(t)
	if rr := env.do(env.ro, "GET", path, nil); rr.Code != http.StatusOK {
		t.Fatalf("GET as read-only = %d", rr.Code)
	}
	body := []byte(`{"scheduled_at":"2026-12-26T03:00:00Z"}`)
	if rr := env.do(env.ro, "PUT", path, body); rr.Code != http.StatusForbidden || !env.hr.at.IsZero() {
		t.Fatalf("PUT as read-only = %d, moved to %v", rr.Code, env.hr.at)
	}
	if rr := env.do(env.sg, "PUT", path, []byte(`{}`)); rr.Code != http.StatusBadRequest {
		t.Fatalf("PUT without a time = %d", rr.Code)
	}
	rr := env.do(env.sg, "PUT", path, body)
	var got apitypes.HostRestart
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil || rr.Code != http.StatusOK || got.ScheduledAt == nil || !got.ScheduledAt.Equal(env.hr.at) {
		t.Fatalf("PUT = %d %s", rr.Code, rr.Body)
	}
}
