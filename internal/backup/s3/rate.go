// SPDX-License-Identifier: Apache-2.0

package s3

import (
	"context"
	"io"
	"time"
)

// rateReader caps the rate at which bytes are read from upstream to at most
// bytesPerSecond, used to keep backup uploads from starving the system.
type rateReader struct {
	src            io.Reader
	bytesPerSecond int64
	ctx            context.Context
	start          time.Time
	sent           int64
}

func newRateReader(ctx context.Context, src io.Reader, bytesPerSecond int64) *rateReader {
	return &rateReader{src: src, bytesPerSecond: bytesPerSecond, ctx: ctx, start: time.Now()}
}

func (r *rateReader) Read(p []byte) (int, error) {
	if r.bytesPerSecond <= 0 {
		return r.src.Read(p)
	}
	// Determine an expected read size. Throttle before reading so bursts are
	// smoothed toward the limit.
	elapsed := time.Since(r.start).Seconds()
	if elapsed > 0 {
		allowed := float64(r.bytesPerSecond) * elapsed
		if float64(r.sent) >= allowed {
			// Wait until the budget catches up.
			need := float64(r.sent)/float64(r.bytesPerSecond) - elapsed
			if need > 0 {
				select {
				case <-r.ctx.Done():
					return 0, r.ctx.Err()
				case <-time.After(time.Duration(need * float64(time.Second))):
				}
			}
		}
	}
	n, err := r.src.Read(p)
	r.sent += int64(n)
	return n, err
}
