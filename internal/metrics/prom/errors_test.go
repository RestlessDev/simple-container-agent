// SPDX-License-Identifier: Apache-2.0

package prom

import (
	"errors"
	"io"
	"testing"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

var errFull = errors.New("client went away")

// failAfter fails every write after the first n.
type failAfter struct{ n, writes int }

func (f *failAfter) Write(p []byte) (int, error) {
	f.writes++
	if f.writes > f.n {
		return 0, errFull
	}
	return len(p), nil
}

// A scrape cut off at any point is an error and stops at once, so a
// partial exposition is never taken for a full one.
func TestProm_WriteErrorsStopTheOutput(t *testing.T) {
	deps := deploymentSamples()
	web := deps[0].Services["web"]
	web.Health = "unhealthy"
	deps[0].Services["db"] = web
	all := &failAfter{n: 1 << 30}
	if err := WriteAll(all, hostSample(), deps); err != nil {
		t.Fatal(err)
	}
	for n := range all.writes {
		w := &failAfter{n: n}
		if err := WriteAll(w, hostSample(), deps); !errors.Is(err, errFull) {
			t.Fatalf("after %d writes: err = %v, want the write error", n, err)
		}
		if w.writes != n+1 {
			t.Fatalf("after %d writes: %d more after the failure", n, w.writes-n-1)
		}
	}
}

func TestProm_NoDeployments(t *testing.T) {
	if err := WriteAll(io.Discard, apitypes.HostSample{}, nil); err != nil {
		t.Fatal(err)
	}
}
