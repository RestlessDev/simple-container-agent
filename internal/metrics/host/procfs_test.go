// SPDX-License-Identifier: Apache-2.0

package host

import (
	"math"
	"os"
	"path/filepath"
	"testing"
)

func fixture(t *testing.T, dir, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", dir, name))
	if err != nil {
		t.Fatalf("read fixture %s/%s: %v", dir, name, err)
	}
	return b
}

func TestParseStat_CPUTimes(t *testing.T) {
	agg, cores := parseStat(fixture(t, "proc1", "stat"))
	if agg.total() != 500 || agg.busy() != 200 {
		t.Fatalf("agg total=%d busy=%d, want 500/200", agg.total(), agg.busy())
	}
	if len(cores) != 2 {
		t.Fatalf("cores = %d, want 2", len(cores))
	}
	if cores[0].total() != 250 || cores[1].total() != 250 {
		t.Fatalf("core totals: %d %d, want 250 250", cores[0].total(), cores[1].total())
	}
}

func TestCPUPercent_FromTwoSnapshots(t *testing.T) {
	prev, _ := parseStat(fixture(t, "proc1", "stat"))
	cur, _ := parseStat(fixture(t, "proc2", "stat"))
	if got := cpuPercent(prev, cur); got != 25.0 {
		t.Fatalf("cpu percent = %v, want 25.0", got)
	}
}

func TestCPUPercent_PerCoreFromTwoSnapshots(t *testing.T) {
	_, prev := parseStat(fixture(t, "proc1", "stat"))
	_, cur := parseStat(fixture(t, "proc2", "stat"))
	for i := range cur {
		if got := cpuPercent(prev[i], cur[i]); got != 25.0 {
			t.Fatalf("core %d percent = %v, want 25.0", i, got)
		}
	}
}

func TestCPUPercent_FirstSampleIsZeroNotNaN(t *testing.T) {
	cur, _ := parseStat(fixture(t, "proc1", "stat"))
	if got := cpuPercent(cpuTimes{}, cur); got != 0 {
		t.Fatalf("first sample percent = %v, want 0", got)
	}
}

func TestCPUPercent_CounterWrapOrDecreaseClampedToZero(t *testing.T) {
	prev, _ := parseStat(fixture(t, "proc2", "stat"))
	cur, _ := parseStat(fixture(t, "proc1", "stat"))
	if got := cpuPercent(prev, cur); got != 0 {
		t.Fatalf("decrease percent = %v, want 0", got)
	}
	// Same snapshot: no time passed.
	if got := cpuPercent(cur, cur); got != 0 {
		t.Fatalf("no-delta percent = %v, want 0", got)
	}
}

func TestParseMeminfo_AvailableUsedFormula(t *testing.T) {
	total, avail, swapTotal, swapFree := parseMeminfo(fixture(t, "proc1", "meminfo"))
	if total != 8589934592 {
		t.Fatalf("total = %d, want 8589934592", total)
	}
	if avail != 5368709120 {
		t.Fatalf("available = %d, want 5368709120", avail)
	}
	if used := total - avail; used != 3221225472 {
		t.Fatalf("used = %d, want 3221225472", used)
	}
	if swapTotal-swapFree != 0 {
		t.Fatalf("swap used = %d, want 0", swapTotal-swapFree)
	}
}

func TestParseMeminfo_FallbackWithoutMemAvailable(t *testing.T) {
	b := []byte("MemTotal:       1000 kB\nMemFree:        400 kB\nBuffers:        100 kB\nCached:         200 kB\nSwapTotal:      500 kB\nSwapFree:       500 kB\n")
	total, avail, _, _ := parseMeminfo(b)
	if total != 1024000 {
		t.Fatalf("total = %d, want 1024000", total)
	}
	if avail != 400*1024+100*1024+200*1024 {
		t.Fatalf("available = %d, want fallback sum", avail)
	}
}

func TestParseLoadavgUptime(t *testing.T) {
	l1, l5, l15 := parseLoadavg(fixture(t, "proc1", "loadavg"))
	if l1 != 0.8 || l5 != 0.7 || l15 != 0.6 {
		t.Fatalf("load = %v %v %v, want 0.8 0.7 0.6", l1, l5, l15)
	}
	if up := parseUptime(fixture(t, "proc1", "uptime")); up != 12345.67 {
		t.Fatalf("uptime = %v, want 12345.67", up)
	}
	if up := parseUptime(fixture(t, "proc2", "uptime")); up != 12350.67 {
		t.Fatalf("uptime2 = %v, want 12350.67", up)
	}
}

func TestParseNetDev_SumsNonLoopbackNonVirtual(t *testing.T) {
	rx, tx, tunRX, tunTX := parseNetDev(fixture(t, "proc1", "net/dev"))
	if rx != 123456789 {
		t.Fatalf("rx = %d, want 123456789 (lo/veth/podman excluded)", rx)
	}
	if tx != 98765432 {
		t.Fatalf("tx = %d, want 98765432", tx)
	}
	if tunRX != 1048576 || tunTX != 2097152 {
		t.Fatalf("tunnel = %d/%d, want 1048576/2097152", tunRX, tunTX)
	}
}

func TestNetRate_FromDeltas(t *testing.T) {
	rx1, tx1, _, _ := parseNetDev(fixture(t, "proc1", "net/dev"))
	rx2, tx2, _, _ := parseNetDev(fixture(t, "proc2", "net/dev"))
	dt := 5.0
	rxBps := float64(rx2-rx1) / dt
	txBps := float64(tx2-tx1) / dt
	if math.Abs(rxBps-12000.0) > 1e-9 {
		t.Fatalf("rx bps = %v, want 12000.0", rxBps)
	}
	if math.Abs(txBps-8000.0) > 1e-9 {
		t.Fatalf("tx bps = %v, want 8000.0", txBps)
	}
}

func TestDisk_UsesDataDirFilesystem(t *testing.T) {
	mount := mountFor(fixture(t, "proc1", "mounts"), "/var/lib/containers")
	if mount != "/var/lib/containers" {
		t.Fatalf("mount = %q, want /var/lib/containers", mount)
	}
	// A path inside the mount resolves to the mount point.
	mount = mountFor(fixture(t, "proc1", "mounts"), "/var/lib/containers/state.db")
	if mount != "/var/lib/containers" {
		t.Fatalf("nested mount = %q, want /var/lib/containers", mount)
	}
	// Longest prefix wins.
	mount = mountFor(fixture(t, "proc1", "mounts"), "/var/lib/containers/sub")
	if mount != "/var/lib/containers" {
		t.Fatalf("longest mount = %q, want /var/lib/containers", mount)
	}
}

func TestMountFor_UnescapesSpaces(t *testing.T) {
	b := []byte("/dev/sda1 /var/lib/containers\\040data xfs rw 0 0\n")
	if got := mountFor(b, "/var/lib/containers data/x"); got != "/var/lib/containers data" {
		t.Fatalf("got %q, want /var/lib/containers data", got)
	}
}
