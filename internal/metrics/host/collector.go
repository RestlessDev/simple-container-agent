// SPDX-License-Identifier: Apache-2.0

package host

import (
	"context"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// Options tunes the collector.
type Options struct {
	Interval time.Duration // sample period, default 5 s
	DataDir  string        // statfs target for disks[0]
	Log      *slog.Logger
}

// AllocatedSource supplies the allocated capacity block (task 20
// ledger); nil means zero.
type AllocatedSource interface {
	Allocated() apitypes.HostAllocated
}

// ContainerCountSource supplies the container census (task 33); nil
// means zero.
type ContainerCountSource interface {
	ContainerCounts() apitypes.HostContainers
}

// TunnelSource supplies the tunnel counters (task 30 Status, sum of
// peers' rx/tx); nil means the wg-sca interface counters are used
// (zero in direct mode).
type TunnelSource interface {
	TunnelCounters() (rx, tx int64)
}

// Collector samples the host every Interval, keeps the latest sample
// for GET /v1/metrics/host, and persists raw rows for the history
// endpoint. A slow disk never blocks sampling: raw rows go through a
// buffered channel and are dropped-oldest (with a counter) when the
// writer lags. Downsampling and pruning run on a 60 s tick.
type Collector struct {
	fs    FS
	clk   sys.Clock
	store *Store
	opts  Options
	alloc AllocatedSource
	cont  ContainerCountSource
	tun   TunnelSource

	mu     sync.RWMutex
	latest apitypes.HostSample
	prev   *procSnapshot

	drops atomic.Int64
}

// procSnapshot is the previous sample's raw inputs, for deltas.
type procSnapshot struct {
	stat    cpuTimes
	perCore []cpuTimes
	netRX   int64
	netTX   int64
	time    time.Time
}

// NewCollector builds a collector. fs is the file surface (realFS in
// production, a fixture in tests).
func NewCollector(fs FS, clk sys.Clock, store *Store, opts Options) *Collector {
	if opts.Interval <= 0 {
		opts.Interval = 5 * time.Second
	}
	if opts.Log == nil {
		opts.Log = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	return &Collector{fs: fs, clk: clk, store: store, opts: opts}
}

// SetSources wires the optional data sources (allocated, containers,
// tunnel). Call before Run.
func (c *Collector) SetSources(alloc AllocatedSource, cont ContainerCountSource, tun TunnelSource) {
	c.alloc = alloc
	c.cont = cont
	c.tun = tun
}

// Run samples every Interval and runs the retention jobs on a 60 s
// tick until ctx is cancelled.
func (c *Collector) Run(ctx context.Context) {
	sampleTicker := c.clk.NewTicker(c.opts.Interval)
	dsTicker := c.clk.NewTicker(time.Minute)
	defer sampleTicker.Stop()
	defer dsTicker.Stop()

	ch := make(chan apitypes.HostSample, 64)
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for s := range ch {
			if err := c.store.Append(ctx, s); err != nil {
				c.opts.Log.Warn("host metrics: persist", "err", err)
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			close(ch)
			<-writerDone
			return
		case <-sampleTicker.C():
			s := c.sample()
			select {
			case ch <- s:
			default:
				// Writer lags: drop the oldest queued sample.
				<-ch
				ch <- s
				c.drops.Add(1)
			}
		case <-dsTicker.C():
			now := c.clk.Now()
			if err := c.store.Downsample(ctx, now); err != nil {
				c.opts.Log.Warn("host metrics: downsample", "err", err)
			}
			if err := c.store.Prune(ctx, now); err != nil {
				c.opts.Log.Warn("host metrics: prune", "err", err)
			}
		}
	}
}

// Latest returns a copy of the most recent sample (zero until the
// first tick).
func (c *Collector) Latest() apitypes.HostSample {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return cloneSample(c.latest)
}

// Drops returns how many samples were dropped because the writer
// lagged (diagnostics).
func (c *Collector) Drops() int64 { return c.drops.Load() }

// sample reads the proc files, computes the deltas and assembles one
// HostSample.
func (c *Collector) sample() apitypes.HostSample {
	now := c.clk.Now().UTC().Truncate(time.Second)
	stat, perCore := parseStat(c.read("/proc/stat"))
	load1, load5, load15 := parseLoadavg(c.read("/proc/loadavg"))
	memTotal, memAvail, swapTotal, swapFree := parseMeminfo(c.read("/proc/meminfo"))
	netRX, netTX, tunRX, tunTX := parseNetDev(c.read("/proc/net/dev"))

	s := apitypes.HostSample{
		Time: now,
		CPU: apitypes.HostCPU{
			Load1:  load1,
			Load5:  load5,
			Load15: load15,
		},
		Memory: apitypes.HostMemory{
			TotalBytes:     memTotal,
			UsedBytes:      memTotal - memAvail,
			AvailableBytes: memAvail,
			SwapUsedBytes:  swapTotal - swapFree,
		},
		Disks: c.readDisk(),
		Network: apitypes.HostNetwork{
			RXBytes: netRX,
			TXBytes: netTX,
		},
		Tunnel: apitypes.HostTunnel{RXBytes: tunRX, TXBytes: tunTX},
	}

	c.mu.Lock()
	if c.prev != nil {
		s.CPU.Percent = cpuPercent(c.prev.stat, stat)
		s.CPU.PerCore = make([]float64, len(perCore))
		for i := range perCore {
			if i < len(c.prev.perCore) {
				s.CPU.PerCore[i] = cpuPercent(c.prev.perCore[i], perCore[i])
			}
		}
		dt := now.Sub(c.prev.time).Seconds()
		if dt > 0 {
			if netRX >= c.prev.netRX {
				s.Network.RXBps = float64(netRX-c.prev.netRX) / dt
			}
			if netTX >= c.prev.netTX {
				s.Network.TXBps = float64(netTX-c.prev.netTX) / dt
			}
		}
	} else {
		s.CPU.PerCore = make([]float64, len(perCore))
	}
	if c.alloc != nil {
		s.Allocated = c.alloc.Allocated()
	}
	if c.cont != nil {
		s.Containers = c.cont.ContainerCounts()
	}
	if c.tun != nil {
		rx, tx := c.tun.TunnelCounters()
		s.Tunnel = apitypes.HostTunnel{RXBytes: rx, TXBytes: tx}
	}
	c.prev = &procSnapshot{stat: stat, perCore: perCore, netRX: netRX, netTX: netTX, time: now}
	c.latest = s
	c.mu.Unlock()
	return s
}

// read reads one proc file through the FS.
func (c *Collector) read(name string) []byte {
	b, err := c.fs.ReadFile(name)
	if err != nil {
		return nil
	}
	return b
}

// readDisk statfs's the data dir and reports the filesystem holding it.
func (c *Collector) readDisk() []apitypes.HostDisk {
	if c.opts.DataDir == "" {
		return nil
	}
	st, err := c.fs.Statfs(c.opts.DataDir)
	if err != nil {
		return nil
	}
	mount := mountFor(c.read("/proc/mounts"), c.opts.DataDir)
	bsize := uint64(st.Bsize)
	return []apitypes.HostDisk{{
		Mount:       mount,
		TotalBytes:  int64(st.Blocks * bsize),
		UsedBytes:   int64((st.Blocks - st.Bfree) * bsize),
		InodesUsed:  int64(st.Files - st.Ffree),
		InodesTotal: int64(st.Files),
	}}
}

// cloneSample deep-copies the slice fields of a sample.
func cloneSample(s apitypes.HostSample) apitypes.HostSample {
	s.CPU.PerCore = append([]float64(nil), s.CPU.PerCore...)
	s.Disks = append([]apitypes.HostDisk(nil), s.Disks...)
	return s
}

// realFS reads /proc and calls statfs(2).
type realFS struct{}

// ReadFile reads a file (e.g. /proc/stat).
func (realFS) ReadFile(name string) ([]byte, error) { return os.ReadFile(name) }

// Statfs calls statfs(2) on path.
func (realFS) Statfs(path string) (Statfs, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return Statfs{}, err
	}
	return Statfs{
		Blocks: st.Blocks,
		Bfree:  st.Bfree,
		Bsize:  st.Bsize,
		Files:  st.Files,
		Ffree:  st.Ffree,
	}, nil
}
