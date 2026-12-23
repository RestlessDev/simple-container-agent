// SPDX-License-Identifier: Apache-2.0

package firewall

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/sys"
)

// Whatever goes wrong while the ruleset is applied is an error, and the
// next Apply tries again.
func TestApply_Failures(t *testing.T) {
	broken := errors.New("broken")
	for name, change := range map[string]func(*testing.T, *Applier, *sys.FakeRunner){
		"nft missing": func(_ *testing.T, _ *Applier, run *sys.FakeRunner) {
			run.On("nft").Return(sys.Result{}, exec.ErrNotFound)
		},
		"nft does not run": func(_ *testing.T, _ *Applier, run *sys.FakeRunner) {
			run.On("nft").Return(sys.Result{}, broken)
		},
		"refused after the check": func(_ *testing.T, _ *Applier, run *sys.FakeRunner) {
			run.On("nft", "-c").Return(sys.Result{}, nil)
			run.On("nft", "-f").Return(sys.Result{ExitCode: 1}, nil)
		},
		"rules file": func(t *testing.T, a *Applier, run *sys.FakeRunner) {
			nftOK(run)
			file := filepath.Join(t.TempDir(), "file")
			if err := os.WriteFile(file, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			a.Cfg.Agent.ConfigDir = file
		},
		"bad model": func(_ *testing.T, a *Applier, _ *sys.FakeRunner) { a.Cfg.Agent.APIPort = 70000 },
		"database": func(t *testing.T, a *Applier, _ *sys.FakeRunner) {
			if err := a.Store.Close(); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			a, _, run, _ := newTestApplier(t, defaultFleet())
			change(t, a, run)
			for try := range 2 {
				if err := a.Apply(context.Background()); err == nil {
					t.Errorf("try %d: no error", try)
				}
			}
		})
	}
}

func TestCurrentAndRemove(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		res               sys.Result
		err               error
		current, removeOK bool
	}{
		"table":       {res: sys.Result{Stdout: []byte("table inet scagent")}, current: true, removeOK: true},
		"no table":    {res: sys.Result{ExitCode: 1, Stderr: []byte("Error: No such file or directory")}, removeOK: true},
		"refused":     {res: sys.Result{ExitCode: 1, Stderr: []byte("Operation not permitted")}},
		"nft missing": {err: exec.ErrNotFound},
		"broken":      {err: errors.New("broken")},
	} {
		a, _, run, _ := newTestApplier(t, defaultFleet())
		run.On("nft").Return(c.res, c.err)
		got, err := a.Current(ctx)
		if (err == nil) != c.current || got != "" != c.current {
			t.Errorf("%s: Current = %q, %v", name, got, err)
		}
		if err := a.Remove(ctx); (err == nil) != c.removeOK {
			t.Errorf("%s: Remove = %v", name, err)
		}
	}
	// After a removal the same ruleset is applied again.
	a, _, run, _ := newTestApplier(t, defaultFleet())
	run.On("nft").Return(sys.Result{}, nil)
	for _, step := range []func(context.Context) error{a.Apply, a.Remove, a.Apply} {
		if err := step(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if len(run.Calls) != 5 {
		t.Errorf("%d nft calls, want 5", len(run.Calls))
	}
}

// No value of the model can add rules of its own to the ruleset.
func TestRender_RefusesBadModels(t *testing.T) {
	bad := []netip.Prefix{{}}
	for name, c := range map[string]struct {
		change func(*Model)
		want   string
	}{
		"API source":    {func(m *Model) { m.APIAllowed = bad }, "APIAllowed"},
		"SSH source":    {func(m *Model) { m.SSHAllowed = bad }, "SSHAllowed"},
		"port":          {func(m *Model) { m.APIPort = -1 }, "out of range"},
		"deployment id": {func(m *Model) { m.Deployments = []Deployment{{DeploymentID: "a; drop"}} }, "valid name"},
		"empty id":      {func(m *Model) { m.Deployments = []Deployment{{}} }, "valid name"},
		"bridge":        {func(m *Model) { m.Deployments = []Deployment{{DeploymentID: "a", Bridge: "b\" accept"}} }, "interface"},
		"subnet":        {func(m *Model) { m.Deployments = []Deployment{{DeploymentID: "a", Subnets: bad}} }, "subnet"},
		"protocol": {func(m *Model) {
			m.Deployments = []Deployment{{DeploymentID: "a", Ports: []PortRule{{Proto: "x", HostPort: 1}}}}
		}, "protocol"},
		"host port": {func(m *Model) { m.Deployments = []Deployment{{DeploymentID: "a", Ports: []PortRule{{Proto: "tcp"}}}} }, "out of range"},
		"group of a port": {func(m *Model) {
			m.Deployments = []Deployment{{DeploymentID: "a", Ports: []PortRule{{Proto: "tcp", HostPort: 1, Groups: []string{"a b"}}}}}
		}, "group"},
		"group name":         {func(m *Model) { m.Groups = []Group{{Name: "a\nb"}} }, "group name"},
		"address in a group": {func(m *Model) { m.Groups = []Group{{Name: "a", Members: []Member{{}}}} }, "member"},
	} {
		m := Model{Mode: "wireguard", TunnelInterface: "wg0", APIPort: 1, SSHPort: 22, WGPort: 2}
		if _, err := Render(m); err != nil {
			t.Fatalf("the model without a mistake: %v", err)
		}
		c.change(&m)
		if _, err := Render(m); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}
