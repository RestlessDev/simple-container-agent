// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// calls is one call of every client method that talks to the agent.
func calls(c *Client) map[string]func(context.Context) error {
	now := time.Now()
	timeout := 5
	e := func(_ any, err error) error { return err }
	return map[string]func(context.Context) error{
		"AgentInfo":           func(ctx context.Context) error { return e(c.AgentInfo(ctx)) },
		"AgentHealth":         func(ctx context.Context) error { return e(c.AgentHealth(ctx)) },
		"Capacity":            func(ctx context.Context) error { return e(c.Capacity(ctx)) },
		"WireGuard":           func(ctx context.Context) error { return e(c.WireGuard(ctx)) },
		"PutNetwork":          func(ctx context.Context) error { return e(c.PutNetwork(ctx, apitypes.SignedBundle{})) },
		"PutConfig":           func(ctx context.Context) error { return e(c.PutConfig(ctx, apitypes.SignedBundle{})) },
		"PutBackupTargets":    func(ctx context.Context) error { return c.PutBackupTargets(ctx, apitypes.BackupTargetsRequest{}) },
		"ListBackupTargets":   func(ctx context.Context) error { return e(c.ListBackupTargets(ctx)) },
		"PutWebhooks":         func(ctx context.Context) error { return c.PutWebhooks(ctx, apitypes.WebhooksRequest{}) },
		"RotateKey":           func(ctx context.Context) error { return e(c.RotateKey(ctx)) },
		"Upgrade":             func(ctx context.Context) error { return e(c.Upgrade(ctx, apitypes.UpgradeRequest{})) },
		"HostRestart":         func(ctx context.Context) error { return e(c.HostRestart(ctx)) },
		"ScheduleHostRestart": func(ctx context.Context) error { return e(c.ScheduleHostRestart(ctx, now)) },
		"Decommission":        func(ctx context.Context) error { return e(c.Decommission(ctx, "agt")) },
		"AgentLogs":           func(ctx context.Context) error { return e(c.AgentLogs(ctx, LogOptions{})) },
		"CreateBackup":        func(ctx context.Context) error { return e(c.CreateBackup(ctx, "d", apitypes.BackupRequest{})) },
		"ListBackups":         func(ctx context.Context) error { return e(c.ListBackups(ctx, "d")) },
		"DiscoverBackups":     func(ctx context.Context) error { return e(c.DiscoverBackups(ctx, "t", "p")) },
		"DeleteBackup":        func(ctx context.Context) error { return e(c.DeleteBackup(ctx, "t", "d", "b")) },
		"VerifyBackup":        func(ctx context.Context) error { return e(c.VerifyBackup(ctx, "d", apitypes.VerifyBackupRequest{})) },
		"CreateDeployment": func(ctx context.Context) error {
			return e(c.CreateDeployment(ctx, apitypes.DeploymentRequest{}, WithWait()))
		},
		"DryRunDeployment":   func(ctx context.Context) error { return e(c.DryRunDeployment(ctx, apitypes.DeploymentRequest{})) },
		"ValidateCompose":    func(ctx context.Context) error { return e(c.ValidateCompose(ctx, apitypes.ComposeValidateRequest{})) },
		"ListDeployments":    func(ctx context.Context) error { return e(c.ListDeployments(ctx, ListOptions{})) },
		"GetDeployment":      func(ctx context.Context) error { return e(c.GetDeployment(ctx, "d")) },
		"UpdateDeployment":   func(ctx context.Context) error { return e(c.UpdateDeployment(ctx, "d", apitypes.DeploymentRequest{})) },
		"PatchDeployment":    func(ctx context.Context) error { return e(c.PatchDeployment(ctx, "d", apitypes.DeploymentPatch{})) },
		"PutHostnames":       func(ctx context.Context) error { return c.PutHostnames(ctx, "d", apitypes.HostnamesRequest{}) },
		"StartDeployment":    func(ctx context.Context) error { return e(c.StartDeployment(ctx, "d")) },
		"StopDeployment":     func(ctx context.Context) error { return e(c.StopDeployment(ctx, "d", &timeout)) },
		"RestartDeployment":  func(ctx context.Context) error { return e(c.RestartDeployment(ctx, "d")) },
		"RedeployDeployment": func(ctx context.Context) error { return e(c.RedeployDeployment(ctx, "d", true)) },
		"DeleteDeployment":   func(ctx context.Context) error { return e(c.DeleteDeployment(ctx, "d")) },
		"Exec":               func(ctx context.Context) error { return e(c.Exec(ctx, "d", apitypes.ExecRequest{})) },
		"ListHostnames":      func(ctx context.Context) error { return e(c.ListHostnames(ctx)) },
		"GetHostname":        func(ctx context.Context) error { return e(c.GetHostname(ctx, "h")) },
		"GetOperation":       func(ctx context.Context) error { return e(c.GetOperation(ctx, "op")) },
		"WaitOperation":      func(ctx context.Context) error { return e(c.WaitOperation(ctx, "op", 0)) },
		"Events":             func(ctx context.Context) error { return e(c.Events(ctx, 0, false)) },
		"DeploymentEvents":   func(ctx context.Context) error { return e(c.DeploymentEvents(ctx, "d", 1, true)) },
		"Logs":               func(ctx context.Context) error { return e(c.Logs(ctx, "d", LogOptions{})) },
		"HostMetrics":        func(ctx context.Context) error { return e(c.HostMetrics(ctx)) },
		"HostMetricsHistory": func(ctx context.Context) error { return e(c.HostMetricsHistory(ctx, now, now, time.Minute)) },
		"DeploymentsMetrics": func(ctx context.Context) error { return e(c.DeploymentsMetrics(ctx)) },
		"DeploymentMetrics":  func(ctx context.Context) error { return e(c.DeploymentMetrics(ctx, "d")) },
		"DeploymentMetricsHistory": func(ctx context.Context) error {
			return e(c.DeploymentMetricsHistory(ctx, "d", now, now, time.Minute))
		},
		"PrometheusText": func(ctx context.Context) error { return e(c.PrometheusText(ctx)) },
		"StreamMetrics":  func(ctx context.Context) error { return e(c.StreamMetrics(ctx, "d")) },
	}
}

// A refusal, a dead agent, an unusable URL and a failing nonce source reach
// the caller of every method as an error.
func TestEveryMethod_ReturnsErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"code":"forbidden","message":"read-only key"}}`))
	}))
	defer srv.Close()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	newClient := func(o Options) *Client {
		c, err := New(o)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	refused := calls(newClient(Options{BaseURL: srv.URL}))
	failing := map[string]map[string]func(context.Context) error{
		"dead agent": calls(newClient(Options{BaseURL: "http://127.0.0.1:1"})),
		"bad URL":    calls(newClient(Options{BaseURL: "http://bad host"})),
		"no nonce":   calls(newClient(Options{BaseURL: srv.URL, SignKey: key, KeyID: "k", Rand: strings.NewReader("")})),
	}
	ctx := context.Background()
	for name, call := range refused {
		if err := call(ctx); !IsAPIError(err, "forbidden") || !strings.Contains(err.Error(), "read-only key") {
			t.Errorf("%s: %v, want the agent's error", name, err)
		}
		for why, all := range failing {
			if err := all[name](ctx); err == nil || IsAPIError(err, "forbidden") {
				t.Errorf("%s with %s: %v", name, why, err)
			}
		}
	}
	var covered, public []string
	for name := range refused {
		covered = append(covered, name)
	}
	typ := reflect.TypeFor[*Client]()
	for i := range typ.NumMethod() {
		public = append(public, typ.Method(i).Name)
	}
	slices.Sort(covered)
	if !slices.Equal(covered, public) {
		t.Errorf("the calls above cover %v\nthe client has %v", covered, public)
	}
}

func TestDo_BadBodies(t *testing.T) {
	body := "["
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if body == "short" {
			w.Header().Set("Content-Length", "100")
		}
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()
	c, err := New(Options{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, body = range []string{"[", "short"} {
		if _, err := c.AgentInfo(ctx); err == nil {
			t.Errorf("response %q: no error", body)
		}
	}
	if _, err := c.CreateDeployment(ctx, apitypes.DeploymentRequest{Compose: strings.Repeat("x", maxBodyBytes)}); err == nil {
		t.Error("a request over the size limit: no error")
	}
	if err := c.do(ctx, "POST", "/", nil, func() {}, nil); err == nil {
		t.Error("a request that is not JSON: no error")
	}
}

func TestNew_BadPins(t *testing.T) {
	for _, pin := range []string{"abc", "sha256:zz", "sha256:00"} {
		if _, err := New(Options{BaseURL: "https://x", AgentSPKIPin: pin}); err == nil {
			t.Errorf("pin %q: no error", pin)
		}
	}
	cfg, err := tlsConfig(Options{AgentSPKIPin: "sha256:" + strings.Repeat("00", 32)})
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][][]byte{nil, {[]byte("x")}} {
		if cfg.VerifyPeerCertificate(raw, nil) == nil {
			t.Errorf("certificates %q were accepted", raw)
		}
	}
}

// Without the option the agent purges the volumes, so keeping them must be
// said explicitly.
func TestDeleteDeployment_KeepVolumes(t *testing.T) {
	var query string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		_, _ = io.WriteString(w, "{}")
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	if _, err := c.DeleteDeployment(context.Background(), "d", WithPurgeVolumes(false)); err != nil || query != "purge_volumes=false" {
		t.Errorf("query = %q, %v; want purge_volumes=false", query, err)
	}
	if _, err := c.DeleteDeployment(context.Background(), "d"); err != nil || query != "" {
		t.Errorf("query = %q, %v; want the agent's default", query, err)
	}
}

func TestWaitOperation_PollsAndCancels(t *testing.T) {
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n++
		if n < 3 {
			_, _ = io.WriteString(w, `{"id":"op","state":"running"}`)
			return
		}
		_, _ = io.WriteString(w, `{"id":"op","state":"failed"}`)
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	op, err := c.WaitOperation(context.Background(), "op", time.Millisecond)
	if err != nil || op.State != apitypes.OpFailed || n != 3 {
		t.Errorf("WaitOperation = %+v, %v after %d polls", op, err, n)
	}
	n = 0
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.WaitOperation(ctx, "op", time.Hour); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a cancelled wait: %v", err)
	}
}

// A stream that drops is reopened after a pause, also when reopening fails.
func TestEvents_FollowSurvivesFailures(t *testing.T) {
	old := eventsReconnectDelay
	eventsReconnectDelay = time.Millisecond
	defer func() { eventsReconnectDelay = old }()
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n++
		switch n {
		case 2:
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			_, _ = io.WriteString(w, "data: {\"seq\":7}\n\nnot json\n")
		}
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	ctx, cancel := context.WithCancel(context.Background())
	ch, err := c.Events(ctx, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if ev := <-ch; ev.Seq != 7 {
			t.Errorf("event = %+v", ev)
		}
	}
	cancel()
	for range ch { // closes
	}
}

// Cancelling ends a stream whose reader has stopped reading.
func TestStreams_StopWhenCancelled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		line := "{\"seq\":1}\n"
		if strings.HasSuffix(r.URL.Path, "/stream") {
			line = "event: host\r\ndata:  {} \r\n\r\n"
		}
		for r.Context().Err() == nil {
			if _, err := io.WriteString(w, line); err != nil {
				return
			}
			_ = http.NewResponseController(w).Flush()
		}
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	closes := func(name string, cancel func(), next func() bool) {
		t.Helper()
		next()
		cancel()
		done := make(chan struct{})
		go func() {
			for next() {
			}
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Errorf("%s did not stop", name)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	events, err := c.Events(ctx, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	closes("events", cancel, func() bool { _, ok := <-events; return ok })
	ctx, cancel = context.WithCancel(context.Background())
	logs, err := c.Logs(ctx, "d", LogOptions{})
	if err != nil {
		t.Fatal(err)
	}
	closes("logs", cancel, func() bool { _, ok := <-logs; return ok })
	ctx, cancel = context.WithCancel(context.Background())
	metrics, err := c.StreamMetrics(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if ev := <-metrics; ev.Event != "host" || string(ev.Data) != "{}" {
		t.Errorf("metrics event = %+v", ev)
	}
	closes("metrics", cancel, func() bool { _, ok := <-metrics; return ok })
}

func TestLogQuery(t *testing.T) {
	q := logQuery(LogOptions{Service: "db", Tail: -1, Since: 5, Until: 10, Streams: []string{"stdout", "stderr"}, Timestamps: true})
	if got := q.Encode(); got != "service=db&since=5&streams=stdout%2Cstderr&tail=all&timestamps=true&until=10" {
		t.Errorf("query = %s", got)
	}
	if q := logQuery(LogOptions{Tail: 20}); q.Get("tail") != "20" {
		t.Errorf("tail = %q", q.Get("tail"))
	}
	for i, want := range map[int64]string{0: "0", -12: "-12", 340: "340"} {
		if got := itoa(i); got != want {
			t.Errorf("itoa(%d) = %q", i, got)
		}
	}
}
