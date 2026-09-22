// SPDX-License-Identifier: Apache-2.0

package firewall

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
)

// nftOK scripts nft to succeed for both -c and -f.
func nftOK(run *sys.FakeRunner) {
	run.On("nft", "-c", "-f", "-").Return(sys.Result{}, nil)
	run.On("nft", "-f", "-").Return(sys.Result{}, nil)
}

func TestApply_ChecksThenApplies(t *testing.T) {
	a, fake, run, st := newTestApplier(t, defaultFleet())
	createDep(t, st, "dep-1", testCompose, "")
	addNetwork(t, fake, "dep-1", "10.89.1.0/24")
	addPort(t, st, "dep-1", 20001, []byte(`["default"]`))
	nftOK(run)

	if err := a.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(run.Calls) != 2 {
		t.Fatalf("nft calls = %d, want 2 (check then apply): %+v", len(run.Calls), run.Calls)
	}
	check, apply := run.Calls[0], run.Calls[1]
	if check.Name != "nft" || strings.Join(check.Args, " ") != "-c -f -" {
		t.Fatalf("first call = %q %v, want nft -c -f -", check.Name, check.Args)
	}
	if apply.Name != "nft" || strings.Join(apply.Args, " ") != "-f -" {
		t.Fatalf("second call = %q %v, want nft -f -", apply.Name, apply.Args)
	}
	// Both must carry the ruleset on stdin.
	for i, c := range run.Calls {
		if c.Stdin == nil {
			t.Fatalf("call %d has no stdin", i)
		}
		data, err := io.ReadAll(c.Stdin)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), "table inet scagent") {
			t.Fatalf("call %d stdin is not the ruleset", i)
		}
	}
}

func TestApply_CheckFailureDoesNotApply(t *testing.T) {
	a, fake, run, st := newTestApplier(t, defaultFleet())
	createDep(t, st, "dep-1", testCompose, "")
	addNetwork(t, fake, "dep-1", "10.89.1.0/24")
	run.On("nft", "-c", "-f", "-").Return(sys.Result{ExitCode: 1, Stderr: []byte("syntax error: unexpected token")}, nil)

	err := a.Apply(context.Background())
	if err == nil {
		t.Fatal("Apply succeeded, want check failure")
	}
	if !strings.Contains(err.Error(), "syntax error") {
		t.Fatalf("error must include nft stderr: %v", err)
	}
	for _, c := range run.Calls {
		if strings.Join(c.Args, " ") == "-f -" {
			t.Fatalf("nft -f ran after a failed check: %+v", run.Calls)
		}
	}
}

func TestApply_SerializedByMutex(t *testing.T) {
	a, fake, run, st := newTestApplier(t, defaultFleet())
	createDep(t, st, "dep-1", testCompose, "")
	addNetwork(t, fake, "dep-1", "10.89.1.0/24")
	addPort(t, st, "dep-1", 20001, []byte(`["default"]`))
	nftOK(run)

	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- a.Apply(context.Background())
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	// One apply does the work; the rest short-circuit on the hash.
	if len(run.Calls) != 2 {
		t.Fatalf("nft calls = %d, want 2 (one apply, seven no-change skips)", len(run.Calls))
	}
}

func TestApply_NoChangeSkipsNft(t *testing.T) {
	a, fake, run, st := newTestApplier(t, defaultFleet())
	createDep(t, st, "dep-1", testCompose, "")
	addNetwork(t, fake, "dep-1", "10.89.1.0/24")
	addPort(t, st, "dep-1", 20001, []byte(`["default"]`))
	nftOK(run)

	if err := a.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := len(run.Calls)
	if err := a.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(run.Calls) != first {
		t.Fatalf("unchanged Apply ran nft again: %d -> %d calls", first, len(run.Calls))
	}
}

func TestApply_PersistsRulesFile(t *testing.T) {
	a, fake, run, st := newTestApplier(t, defaultFleet())
	a.Cfg.Agent.ConfigDir = t.TempDir()
	createDep(t, st, "dep-1", testCompose, "")
	addNetwork(t, fake, "dep-1", "10.89.1.0/24")
	addPort(t, st, "dep-1", 20001, []byte(`["default"]`))
	nftOK(run)

	if err := a.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(a.Cfg.Agent.ConfigDir, "firewall.nft")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("rules file not written: %v", err)
	}
	if !strings.Contains(string(data), "table inet scagent") {
		t.Fatalf("rules file does not contain the ruleset")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("rules file mode = %o, want 600", perm)
	}
}

func TestApply_GroupsErrorFailsClosed(t *testing.T) {
	a, _, run, _ := newTestApplier(t, defaultFleet())
	a.Groups.(*FakeGroupSource).SetError(context.DeadlineExceeded)
	if err := a.Apply(context.Background()); err == nil {
		t.Fatal("Apply succeeded with a failing GroupSource")
	}
	if len(run.Calls) != 0 {
		t.Fatalf("nft ran despite the group error: %+v", run.Calls)
	}
}
