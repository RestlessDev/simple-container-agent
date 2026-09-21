// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

type fakeClock struct{ now time.Time }

func (c fakeClock) Now() time.Time { return c.now }

func mustParseTime(t *testing.T, s string) time.Time {
	t.Helper()
	ts, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return ts
}

// TestTimes_AreUTC pins that the Now/UTC helpers return UTC times, which
// marshal with a Z suffix, and that a time.Time with a non-UTC zone does
// not (so constructors must use the helpers).
func TestTimes_AreUTC(t *testing.T) {
	loc := time.FixedZone("CEST", 2*3600)
	ts := time.Date(2026, 9, 20, 15, 4, 5, 0, loc)

	// A raw non-UTC time keeps its offset; the helpers fix that.
	raw, err := json.Marshal(ts)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(raw), "+02:00") {
		t.Errorf("raw non-UTC time marshaled as %s, want +02:00 offset", raw)
	}

	clk := fakeClock{now: ts}
	now := Now(clk)
	if now.Location() != time.UTC {
		t.Errorf("Now(clk).Location() = %v, want UTC", now.Location())
	}
	if now.Hour() != 13 {
		t.Errorf("Now(clk) = %v, want 13:04:05 UTC", now)
	}
	nowJSON, err := json.Marshal(now)
	if err != nil {
		t.Fatalf("marshal now: %v", err)
	}
	if !strings.HasSuffix(string(nowJSON), "Z\"") {
		t.Errorf("Now(clk) marshaled as %s, want Z suffix", nowJSON)
	}

	converted := UTC(ts)
	if converted.Location() != time.UTC {
		t.Errorf("UTC(t).Location() = %v, want UTC", converted.Location())
	}
	if converted.Hour() != 13 {
		t.Errorf("UTC(t) = %v, want 13:04:05 UTC", converted)
	}
	convJSON, err := json.Marshal(converted)
	if err != nil {
		t.Fatalf("marshal converted: %v", err)
	}
	if !strings.HasSuffix(string(convJSON), "Z\"") {
		t.Errorf("UTC(t) marshaled as %s, want Z suffix", convJSON)
	}
}
