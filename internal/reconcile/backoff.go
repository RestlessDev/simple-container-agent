// SPDX-License-Identifier: Apache-2.0

package reconcile

import "time"

// Crash-loop backoff (task 31): 1 s doubling to 5 min, reset after a
// 10 min healthy run, and a deployment is marked crashlooping after 5
// restarts in 10 min.
const (
	// crashLoopWindow is how long restart history counts.
	crashLoopWindow = 10 * time.Minute
	// healthyWindow is how long a container must run to reset backoff.
	healthyWindow = 10 * time.Minute
	// maxRestartsInWindow marks a deployment crashlooping.
	maxRestartsInWindow = 5
	// maxBackoff is the cap of the doubling schedule.
	maxBackoff = 300 * time.Second
	// staleCreateWindow is how long a creating deployment may sit with
	// no live operation before it is marked failed.
	staleCreateWindow = 10 * time.Minute
)

// backoffDelay returns the crash-loop restart delay for the n-th
// restart in the current window: 1, 2, 4, ... doubling, capped at
// 300 s (5 min). n is the number of restarts already recorded.
func backoffDelay(n int) time.Duration {
	if n < 0 {
		n = 0
	}
	if n >= 9 {
		return maxBackoff
	}
	return time.Duration(1<<n) * time.Second
}

// recentRestarts returns the restart times inside the crash-loop
// window, oldest first.
func recentRestarts(times []time.Time, now time.Time) []time.Time {
	var out []time.Time
	for _, t := range times {
		if now.Sub(t) <= crashLoopWindow {
			out = append(out, t)
		}
	}
	return out
}
