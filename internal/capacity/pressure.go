// SPDX-License-Identifier: Apache-2.0

package capacity

import (
	"context"
)

// Pressure is the host disk-pressure level (guide §14.4).
type Pressure int

// Disk-pressure levels.
const (
	PressureNone Pressure = iota
	PressureLow
	PressureCritical
)

// DiskProbe reports the host's actual free disk as a percentage of the
// data disk. The real probe is a statfs reading; tests fake it.
type DiskProbe interface {
	FreePercent(ctx context.Context) (float64, error)
}

// DiskPressure returns the disk-pressure level from the probe. A probe
// error fails closed: the level is PressureLow so admission refuses.
func (l *Ledger) DiskPressure(ctx context.Context) (Pressure, error) {
	pct, err := l.probe.FreePercent(ctx)
	if err != nil {
		return PressureLow, err
	}
	switch {
	case pct < l.cfg.DiskCriticalPercent:
		return PressureCritical, nil
	case pct < l.cfg.DiskLowPercent:
		return PressureLow, nil
	}
	return PressureNone, nil
}
