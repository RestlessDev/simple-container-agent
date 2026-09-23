// SPDX-License-Identifier: Apache-2.0

package logs

import (
	"context"
	"reflect"

	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// merge is a k-way merge of the per-service streams: it holds one
// pending line per stream and always emits the smallest timestamp
// (zero timestamps count as smallest, i.e. arrival order). In follow
// mode it emits as soon as any line is available (live streaming) and
// ends when every stream that delivered a line has closed; in snapshot
// mode it emits only when every open stream is primed (strict order)
// and ends when all streams close.
func merge(ctx context.Context, streams map[string]<-chan apitypes.LogLine, out chan<- apitypes.LogLine, follow bool) {
	defer close(out)
	pending := make(map[string]apitypes.LogLine, len(streams))
	open := make(map[string]bool, len(streams))
	delivered := make(map[string]bool, len(streams))
	deliveredTotal := 0
	openDelivered := 0
	for svc := range streams {
		open[svc] = true
	}
	// Prime: one pending line per stream, non-blocking so open-but-empty
	// follow streams do not stall the merge.
	for svc, ch := range streams {
		select {
		case line, ok := <-ch:
			if ok {
				pending[svc] = line
				delivered[svc] = true
				deliveredTotal++
				openDelivered++
			} else {
				delete(open, svc)
			}
		default:
		}
	}
	for len(open) > 0 {
		// Follow: end when every stream that delivered a line has closed.
		if follow && deliveredTotal > 0 && openDelivered == 0 {
			return
		}
		// Emit the smallest pending line when we have one and either we
		// are following (live) or every open stream is primed (snapshot
		// keeps strict timestamp order).
		if len(pending) > 0 && (follow || len(pending) == len(open)) {
			best := ""
			for svc := range pending {
				if best == "" || pending[svc].TS.Before(pending[best].TS) {
					best = svc
				}
			}
			select {
			case out <- pending[best]:
			case <-ctx.Done():
				return
			}
			delete(pending, best)
			// Refill best: blocking in snapshot (the stream delivers or
			// closes), non-blocking in follow.
			if follow {
				select {
				case line, ok := <-streams[best]:
					if ok {
						pending[best] = line
					} else {
						delete(open, best)
						if delivered[best] {
							openDelivered--
						}
					}
				default:
				}
			} else {
				select {
				case line, ok := <-streams[best]:
					if ok {
						pending[best] = line
					} else {
						delete(open, best)
						if delivered[best] {
							openDelivered--
						}
					}
				case <-ctx.Done():
					return
				}
			}
			continue
		}
		// Nothing to emit: block on any open stream that has no pending
		// line (a stream with a pending line must not be overwritten).
		unprimed := make(map[string]bool, len(open))
		for svc := range open {
			if _, ok := pending[svc]; !ok {
				unprimed[svc] = true
			}
		}
		svc, line, ok, done := selectAny(ctx, streams, unprimed)
		if done {
			return
		}
		if ok {
			pending[svc] = line
			if !delivered[svc] {
				delivered[svc] = true
				deliveredTotal++
				openDelivered++
			}
		} else {
			delete(open, svc)
			if delivered[svc] {
				openDelivered--
			}
		}
	}
}

// selectAny blocks until a line arrives on any of the given streams or
// ctx is done. done reports ctx cancellation; ok reports a line (false
// = the stream closed).
func selectAny(ctx context.Context, streams map[string]<-chan apitypes.LogLine, want map[string]bool) (svc string, line apitypes.LogLine, ok, done bool) {
	cases := make([]reflect.SelectCase, 0, len(want)+1)
	svcOf := make([]string, 0, len(want))
	cases = append(cases, reflect.SelectCase{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(ctx.Done())})
	for s := range want {
		cases = append(cases, reflect.SelectCase{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(streams[s])})
		svcOf = append(svcOf, s)
	}
	chosen, v, ok := reflect.Select(cases)
	if chosen == 0 {
		return "", apitypes.LogLine{}, false, true
	}
	svc = svcOf[chosen-1]
	if !ok {
		return svc, apitypes.LogLine{}, false, false
	}
	return svc, v.Interface().(apitypes.LogLine), true, false
}
