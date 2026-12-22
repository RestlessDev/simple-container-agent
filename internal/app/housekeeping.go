// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"log/slog"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/sys"
)

// operationRetention is how long finished operations are kept: as long as
// events (guide §9.3 promises at least 24 hours).
const operationRetention = 7 * 24 * time.Hour

// idempotencyRetention is how long a stored response is replayed (guide
// §9.2); older rows are dead weight.
const idempotencyRetention = 24 * time.Hour

// housekeeper applies the retention of the state database's growing tables
// at startup and every hour.
type housekeeper struct {
	events interface{ Prune(context.Context) error }
	ops    interface {
		Prune(ctx context.Context, olderThan time.Duration) (int, error)
	}
	idempotency interface {
		IdempotencyPrune(ctx context.Context, olderThan time.Time) (int, error)
	}
	clk sys.Clock
	log *slog.Logger
}

func (h *housekeeper) Run(ctx context.Context) {
	for {
		h.sweep(ctx)
		select {
		case <-ctx.Done():
			return
		case <-h.clk.After(time.Hour):
		}
	}
}

func (h *housekeeper) sweep(ctx context.Context) {
	if err := h.events.Prune(ctx); err != nil {
		h.log.Warn("housekeeping: events", "err", err)
	}
	if _, err := h.ops.Prune(ctx, operationRetention); err != nil {
		h.log.Warn("housekeeping: operations", "err", err)
	}
	if _, err := h.idempotency.IdempotencyPrune(ctx, h.clk.Now().Add(-idempotencyRetention)); err != nil {
		h.log.Warn("housekeeping: idempotency records", "err", err)
	}
}
