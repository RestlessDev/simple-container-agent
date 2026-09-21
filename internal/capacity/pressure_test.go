// SPDX-License-Identifier: Apache-2.0

package capacity

import (
	"context"
	"errors"
	"testing"

	"github.com/RestlessDev/simple-container-agent/code/internal/testutil"
)

func TestDiskPressure_Levels(t *testing.T) {
	for _, tc := range []struct {
		pct  float64
		want Pressure
	}{
		{pct: 12.0, want: PressureNone},
		{pct: 9.0, want: PressureLow},
		{pct: 2.9, want: PressureCritical},
		{pct: 3.0, want: PressureLow}, // exactly critical threshold is low, not critical
	} {
		l := newTestLedger(t, defaultHost(), defaultCfg(), tc.pct)
		got, err := l.DiskPressure(context.Background())
		if err != nil {
			t.Fatalf("DiskPressure(%v): %v", tc.pct, err)
		}
		if got != tc.want {
			t.Fatalf("DiskPressure(%v) = %v, want %v", tc.pct, got, tc.want)
		}
	}
}

func TestDiskPressure_ThresholdsConfigurable(t *testing.T) {
	cfg := defaultCfg()
	cfg.DiskLowPercent = 5
	cfg.DiskCriticalPercent = 1
	for _, tc := range []struct {
		pct  float64
		want Pressure
	}{
		{pct: 6.0, want: PressureNone},
		{pct: 4.0, want: PressureLow},
		{pct: 0.5, want: PressureCritical},
	} {
		l := newTestLedger(t, defaultHost(), cfg, tc.pct)
		got, err := l.DiskPressure(context.Background())
		if err != nil {
			t.Fatalf("DiskPressure(%v): %v", tc.pct, err)
		}
		if got != tc.want {
			t.Fatalf("DiskPressure(%v) = %v, want %v", tc.pct, got, tc.want)
		}
	}
}

func TestDiskPressure_ProbeErrorFailsClosed(t *testing.T) {
	l := New(testutil.TempStore(t), defaultHost(), defaultCfg(), fakeProbe{err: errors.New("statfs failed")})
	got, err := l.DiskPressure(context.Background())
	if err == nil {
		t.Fatalf("DiskPressure err = nil, want the probe error")
	}
	if got != PressureLow {
		t.Fatalf("DiskPressure = %v, want PressureLow (fail closed)", got)
	}
}
