// SPDX-License-Identifier: Apache-2.0

package host

import (
	"bufio"
	"bytes"
	"strconv"
	"strings"
)

// FS is the file surface the collector reads. The real implementation
// reads /proc and calls statfs; tests use a fixture directory.
type FS interface {
	ReadFile(name string) ([]byte, error)
	Statfs(path string) (Statfs, error)
}

// Statfs is the subset of the statfs(2) result the collector needs.
type Statfs struct {
	Blocks uint64 // total data blocks
	Bfree  uint64 // free blocks
	Bsize  int64  // block size in bytes
	Files  uint64 // total inodes
	Ffree  uint64 // free inodes
}

// cpuTimes is one /proc/stat cpu line (jiffies since boot).
type cpuTimes struct {
	user, nice, system, idle, iowait, irq, softirq, steal uint64
}

// total is every jiffy counted for the cpu.
func (c cpuTimes) total() uint64 {
	return c.user + c.nice + c.system + c.idle + c.iowait + c.irq + c.softirq + c.steal
}

// busy is the jiffies not idle: total minus idle and iowait.
func (c cpuTimes) busy() uint64 { return c.total() - c.idle - c.iowait }

// parseStat parses /proc/stat: the aggregate cpu line plus one entry
// per core (cpuN lines).
func parseStat(b []byte) (cpuTimes, []cpuTimes) {
	var agg cpuTimes
	var cores []cpuTimes
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "cpu") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		ct := cpuTimes{
			user:    atou(f[1]),
			nice:    atou(f[2]),
			system:  atou(f[3]),
			idle:    atou(f[4]),
			iowait:  atouAt(f, 5),
			irq:     atouAt(f, 6),
			softirq: atouAt(f, 7),
			steal:   atouAt(f, 8),
		}
		if f[0] == "cpu" {
			agg = ct
		} else {
			cores = append(cores, ct)
		}
	}
	return agg, cores
}

// cpuPercent is the busy percentage between two snapshots: Δbusy /
// Δtotal × 100. It is 0 for the first sample (a zero prev), on counter
// wrap or decrease, and when no time passed.
func cpuPercent(prev, cur cpuTimes) float64 {
	if prev == (cpuTimes{}) {
		return 0
	}
	if cur.total() < prev.total() || cur.busy() < prev.busy() {
		return 0
	}
	dt := cur.total() - prev.total()
	if dt == 0 {
		return 0
	}
	return float64(cur.busy()-prev.busy()) / float64(dt) * 100
}

// parseMeminfo parses /proc/meminfo, returning total, available, swap
// total and swap free in bytes. MemAvailable may be absent on ancient
// kernels; the fallback is MemFree+Buffers+Cached.
func parseMeminfo(b []byte) (total, available, swapTotal, swapFree int64) {
	vals := map[string]int64{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := sc.Text()
		key, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			continue
		}
		kb, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil {
			continue
		}
		vals[key] = kb * 1024
	}
	total = vals["MemTotal"]
	swapTotal = vals["SwapTotal"]
	swapFree = vals["SwapFree"]
	if a, ok := vals["MemAvailable"]; ok {
		available = a
	} else {
		available = vals["MemFree"] + vals["Buffers"] + vals["Cached"]
	}
	return total, available, swapTotal, swapFree
}

// parseLoadavg parses /proc/loadavg (load1 load5 load15 ...).
func parseLoadavg(b []byte) (load1, load5, load15 float64) {
	f := strings.Fields(string(b))
	if len(f) >= 3 {
		load1, _ = strconv.ParseFloat(f[0], 64)
		load5, _ = strconv.ParseFloat(f[1], 64)
		load15, _ = strconv.ParseFloat(f[2], 64)
	}
	return load1, load5, load15
}

// parseUptime parses /proc/uptime (uptime idle).
func parseUptime(b []byte) float64 {
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0
	}
	up, _ := strconv.ParseFloat(f[0], 64)
	return up
}

// parseNetDev parses /proc/net/dev, summing the rx/tx bytes of every
// non-loopback, non-virtual interface into the network counters. The
// wg-sca interface feeds the tunnel counters instead (it is excluded
// from network). Virtual interfaces (veth*, podman*, ...) are skipped.
func parseNetDev(b []byte) (netRX, netTX, tunRX, tunTX int64) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := sc.Text()
		iface, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		iface = strings.TrimSpace(iface)
		if iface == "" {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 16 {
			continue
		}
		rx, _ := strconv.ParseInt(f[0], 10, 64)
		tx, _ := strconv.ParseInt(f[8], 10, 64)
		switch {
		case iface == "lo" || strings.HasPrefix(iface, "veth") || strings.HasPrefix(iface, "podman"):
			// loopback and virtual: ignored
		case iface == "wg-sca":
			tunRX, tunTX = rx, tx
		default:
			netRX += rx
			netTX += tx
		}
	}
	return netRX, netTX, tunRX, tunTX
}

// mountFor returns the mount point of the filesystem holding path: the
// longest mount point that is a path prefix of path (or equal).
func mountFor(mounts []byte, path string) string {
	best := ""
	sc := bufio.NewScanner(bytes.NewReader(mounts))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		mp := unescapeMount(f[1])
		if mp == path || strings.HasPrefix(path, mp+"/") {
			if len(mp) > len(best) {
				best = mp
			}
		}
	}
	if best == "" {
		return path
	}
	return best
}

// unescapeMount decodes the \040 (space) escapes of /proc/mounts.
func unescapeMount(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func atou(s string) uint64 {
	n, _ := strconv.ParseUint(s, 10, 64)
	return n
}

func atouAt(f []string, i int) uint64 {
	if i >= len(f) {
		return 0
	}
	return atou(f[i])
}
