// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apiserver/deployments"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func listState(t *testing.T) (deploymentState, *state.Store) {
	t.Helper()
	st, ctx := testutil.TempStore(t), context.Background()
	for _, d := range []state.Deployment{
		{ID: "a", State: "running", Desired: "running", LabelsJSON: []byte(`{"team":"x"}`), HostnamesJSON: []byte(`["a.example.com"]`)},
		// A deployment that failed is still meant to run.
		{ID: "b", State: "failed", Desired: "running", LabelsJSON: []byte(`{"team":"x","tier":"db"}`)},
		{ID: "c", State: "stopped", Desired: "stopped", HostnamesJSON: []byte(`["c.example.com"]`)},
		{ID: "d", State: "running", Desired: "running"},
	} {
		d.IDMapIndex = -1
		d.SpecJSON = []byte(`{"services":{"web":{"ports":[{"container_port":80}]}}}`)
		if err := st.CreateDeployment(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	return deploymentState{st: st, clk: sys.RealClock{}}, st
}

func listIDs(t *testing.T, s deploymentState, f deployments.ListFilter) ([]string, string) {
	t.Helper()
	sums, next, err := s.List(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, sum := range sums {
		ids = append(ids, sum.DeploymentID)
	}
	return ids, next
}

func TestDeploymentState_ListFilters(t *testing.T) {
	s, _ := listState(t)
	for name, c := range map[string]struct {
		f    deployments.ListFilter
		want []string
	}{
		"all":      {deployments.ListFilter{}, []string{"a", "b", "c", "d"}},
		"running":  {deployments.ListFilter{State: "running"}, []string{"a", "d"}},
		"failed":   {deployments.ListFilter{State: "failed"}, []string{"b"}},
		"stopped":  {deployments.ListFilter{State: "stopped"}, []string{"c"}},
		"label":    {deployments.ListFilter{Labels: map[string]string{"team": "x"}}, []string{"a", "b"}},
		"labels":   {deployments.ListFilter{Labels: map[string]string{"team": "x", "tier": "db"}}, []string{"b"}},
		"hostname": {deployments.ListFilter{Hostname: "c.example.com"}, []string{"c"}},
	} {
		if got, next := listIDs(t, s, c.f); !slices.Equal(got, c.want) || next != "" {
			t.Errorf("%s: %v, next %q; want %v", name, got, next, c.want)
		}
	}
}

func TestDeploymentState_ListPages(t *testing.T) {
	s, st := listState(t)
	page, next := listIDs(t, s, deployments.ListFilter{Limit: 2})
	if !slices.Equal(page, []string{"a", "b"}) || next != "b" {
		t.Fatalf("first page %v, next %q", page, next)
	}
	// Deleting the deployment the cursor names must not restart the list.
	if err := st.DeleteDeployment(context.Background(), "b"); err != nil {
		t.Fatal(err)
	}
	page, next = listIDs(t, s, deployments.ListFilter{Limit: 2, Cursor: next})
	if !slices.Equal(page, []string{"c", "d"}) || next != "" {
		t.Errorf("second page %v, next %q", page, next)
	}
}

type listPodman struct {
	podman.Client
	list []podman.ContainerInfo
	err  error
}

func (p listPodman) ListContainers(context.Context, map[string]string) ([]podman.ContainerInfo, error) {
	return p.list, p.err
}

func TestDeploymentState_Get(t *testing.T) {
	st, ctx := testutil.TempStore(t), context.Background()
	if err := st.SetIdentity(ctx, state.Identity{AgentID: "agt", TunnelIP: "10.77.0.7"}); err != nil {
		t.Fatal(err)
	}
	spec := `{"deployment_id":"app","env":{"PASSWORD":"hunter2"},` +
		`"compose":"services:\n  web:\n    image: nginx\n    ports: [\"80\"]\n  job:\n    image: busybox\n",` +
		`"backup":{"target":"s3","schedule":"0 3 * * *"}}`
	if err := st.CreateDeployment(ctx, state.Deployment{
		ID: "app", State: "failed", Desired: "running", SpecJSON: []byte(spec),
		HostnamesJSON: []byte(`["app.example.com"]`), LastErrorJSON: []byte(`{"code":"deploy_failed","message":"no"}`),
	}); err != nil {
		t.Fatal(err)
	}
	if err := (backupDeploymentState{st}).SetLastBackupAt(ctx, "app", time.Unix(1000, 0)); err != nil {
		t.Fatal(err)
	}
	started := time.Unix(2000, 0)
	pod := listPodman{list: []podman.ContainerInfo{
		{ID: "c1", State: "exited", ExitCode: 3, RestartCount: 2, StartedAt: started, Labels: map[string]string{serviceLabel: "web"}},
		{ID: "c2", State: "running", Labels: map[string]string{serviceLabel: "job"}},
		{ID: "c3", Labels: map[string]string{serviceLabel: "removed"}},
		{ID: "c4"},
	}}
	s := deploymentState{st: st, pod: pod, clk: sys.RealClock{}}
	d, err := s.Get(ctx, "app", true)
	if err != nil {
		t.Fatal(err)
	}
	if d.Env["PASSWORD"] != "***" {
		t.Errorf("env = %v, values must stay hidden", d.Env)
	}
	if d.LastError == nil || d.Backup == nil || d.Backup.LastBackupAt == nil || d.Backup.LastBackupAt.Unix() != 1000 {
		t.Errorf("last error %+v, backup %+v", d.LastError, d.Backup)
	}
	if len(d.Ports) != 1 || d.Ports[0].HostIP != "10.77.0.7" || d.Ports[0].ContainerPort != 80 {
		t.Errorf("ports = %+v", d.Ports)
	}
	web, job := d.Services["web"], d.Services["job"]
	if web.ExitCode == nil || *web.ExitCode != 3 || web.StartedAt == nil || !web.StartedAt.Equal(started) || web.RestartCount != 2 {
		t.Errorf("web = %+v", web)
	}
	if job.State != "running" || job.ExitCode != nil || len(d.Services) != 2 {
		t.Errorf("job = %+v of %d services", job, len(d.Services))
	}
	// Without Podman the stored state is still an answer.
	s.pod = listPodman{err: errors.New("podman is down")}
	if d, err := s.Get(ctx, "app", true); err != nil || d.Services["web"].State != "stopped" {
		t.Errorf("Get without Podman = %+v, %v", d.Services, err)
	}
}

func TestDeploymentState_Errors(t *testing.T) {
	s, st := listState(t)
	ctx := context.Background()
	if _, err := s.Get(ctx, "missing", false); err == nil {
		t.Error("Get of a missing deployment: no error")
	}
	if err := st.CreateDeployment(ctx, state.Deployment{ID: "broken", SpecJSON: []byte("["), IDMapIndex: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, "broken", false); err == nil {
		t.Error("Get of a broken spec: no error")
	}
	if _, _, err := s.List(ctx, deployments.ListFilter{}); err == nil {
		t.Error("List with a broken spec: no error")
	}
	_ = st.Close()
	if _, err := s.Get(ctx, "a", false); err == nil {
		t.Error("Get on a closed database: no error")
	}
	if _, _, err := s.List(ctx, deployments.ListFilter{}); err == nil {
		t.Error("List on a closed database: no error")
	}
	if _, err := (hostnameIndex{st}).All(ctx); err == nil {
		t.Error("All on a closed database: no error")
	}
	if ip := (hostnameIndex{st}).tunnelIP(ctx); ip != "" {
		t.Errorf("tunnel IP = %q", ip)
	}
}

func TestHostnameIndex(t *testing.T) {
	_, st := listState(t)
	ctx := context.Background()
	if err := st.SetIdentity(ctx, state.Identity{AgentID: "agt", TunnelIP: "10.77.0.7"}); err != nil {
		t.Fatal(err)
	}
	if err := st.WithTx(ctx, func(tx *state.Tx) error {
		return tx.InsertPortAllocation(ctx, state.PortAllocation{
			DeploymentID: "a", Service: "web", ContainerPort: 80, Protocol: "tcp", HostPort: 20001,
		})
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := hostnameIndex{st}.All(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// "c" has a hostname but publishes nothing.
	want := apitypes.HostnameRow{
		Hostname: "a.example.com", DeploymentID: "a", Service: "web",
		ContainerPort: 80, Protocol: "tcp", HostIP: "10.77.0.7", HostPort: 20001,
	}
	if got, _ := json.Marshal(rows); len(rows) != 1 || rows[0] != want {
		t.Errorf("rows = %s", got)
	}
}
