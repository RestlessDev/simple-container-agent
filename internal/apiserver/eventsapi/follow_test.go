// SPDX-License-Identifier: Apache-2.0

package eventsapi

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/events"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func TestEvents_BadParameters(t *testing.T) {
	env := newTestEnv(t)
	for query, param := range map[string]string{"since=x": "since", "since=-1": "since", "follow=maybe": "follow"} {
		rr := env.get(env.sg, "/v1/events?"+query)
		if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), `"`+param+`"`) {
			t.Errorf("%s = %d %s, want 400 about %s", query, rr.Code, rr.Body, param)
		}
	}
	if err := env.st.Close(); err != nil {
		t.Fatal(err)
	}
	if rr := env.get(env.sg, "/v1/deployments/app-1/events"); rr.Code != http.StatusInternalServerError {
		t.Errorf("closed database = %d, want 500", rr.Code)
	}
	for _, path := range []string{"/v1/events", "/v1/events?follow=true"} {
		if rr := env.get(env.sg, path); rr.Body.Len() != 0 {
			t.Errorf("%s with a closed database sent %s", path, rr.Body)
		}
	}
}

// A followed feed of one deployment carries only its events, and ends when
// the deployment is deleted or after an hour.
func TestEvents_FollowEnds(t *testing.T) {
	for name, end := range map[string]func(*testEnv){
		"deployment deleted": func(env *testEnv) {
			if err := env.st.DeleteDeployment(t.Context(), "app-1"); err != nil {
				t.Error(err)
			}
			env.clk.Advance(deletedPollInterval)
		},
		"after an hour": func(env *testEnv) { env.clk.Advance(maxFollowDuration) },
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			req := env.sg.req("GET", "/v1/deployments/app-1/events?follow=true", nil).WithContext(t.Context())
			rr := newSyncRecorder()
			done := make(chan struct{})
			go func() {
				env.api.Handler().ServeHTTP(rr, req)
				close(done)
			}()
			env.bus.Publish(events.Event{Type: apitypes.EventServiceDied, DeploymentID: "app-2"})
			env.bus.Publish(events.Event{Type: apitypes.EventServiceStarted, DeploymentID: "app-1"})
			waitFor(t, func() bool { return strings.Contains(rr.body(), "service.started") })
			if strings.Contains(rr.body(), "app-2") {
				t.Errorf("another deployment's event: %s", rr.body())
			}
			end(env)
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("the feed did not end")
			}
		})
	}
}
