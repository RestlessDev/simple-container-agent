// SPDX-License-Identifier: Apache-2.0

package state

import (
	"database/sql"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
)

// timeRFC3339Nano is the timestamp format used for every TEXT timestamp
// column: RFC 3339 with nanoseconds, UTC.
const timeRFC3339Nano = time.RFC3339Nano

// Tx is a transaction handle. It exposes only its own methods (never the
// auto-transaction *Store methods), which makes the single-connection
// deadlock impossible to hit by accident.
type Tx struct {
	tx  *sql.Tx
	clk sys.Clock
}

// now returns the current time in RFC 3339 nano UTC text.
func (tx *Tx) now() string { return tx.clk.Now().UTC().Format(timeRFC3339Nano) }
