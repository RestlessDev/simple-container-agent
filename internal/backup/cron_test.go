// SPDX-License-Identifier: Apache-2.0

package backup

import (
	"testing"
	"time"
)

func mustParse(t *testing.T, expr string) *cron {
	t.Helper()
	c, err := parseCron(expr)
	if err != nil {
		t.Fatalf("parse %q: %v", expr, err)
	}
	return c
}

func TestCron_ParseSubset(t *testing.T) {
	if c := mustParse(t, "0 3 * * *"); !c.hour[3] || !c.minute[0] {
		t.Fatal("every day at 03:00")
	}
	if c := mustParse(t, "*/15 * * * *"); !c.minute[0] || !c.minute[15] || !c.minute[30] || !c.minute[45] || c.minute[7] {
		t.Fatal("*/15 every hour quarter")
	}
	if c := mustParse(t, "0 0 1 * *"); !c.dom[1] {
		t.Fatal("first of month")
	}
	if c := mustParse(t, "30 2 1-5 * *"); !c.dom[1] || !c.dom[5] || c.dom[6] {
		t.Fatal("list/range day-of-month")
	}
	if c := mustParse(t, "0 6 * * 0"); !c.dow[0] {
		t.Fatal("Sunday via 0")
	}
	if c := mustParse(t, "0 6 * * 7"); !c.dow[0] {
		t.Fatal("Sunday via 7")
	}
	if c := mustParse(t, "5 */2 * * *"); !c.hour[0] || !c.hour[2] || c.hour[23] {
		t.Fatal("every other hour")
	}
}

func TestCron_Invalid(t *testing.T) {
	for _, expr := range []string{
		"", "60 * * * *", "0 24 * * *", "0 0 0 * *", "0 0 * 0 *", "0 0 * * 8",
		"0 0 * *", "a 0 * * *", "0 0 * * * *", "*/0 * * * *", "0 0 * jan *",
	} {
		if _, err := parseCron(expr); err == nil {
			t.Errorf("%q: expected error", expr)
		}
	}
}

func TestCron_NextAfter(t *testing.T) {
	// Every day at 03:00.
	c := mustParse(t, "0 3 * * *")
	base := time.Date(2026, 9, 20, 0, 0, 0, 0, time.UTC)
	next := c.nextAfter(base)
	want := time.Date(2026, 9, 20, 3, 0, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Fatalf("next for 0 3 * * * from midnight: got %s want %s", next, want)
	}
	// After the 03:00 slot on the same day, next is *tomorrow*.
	after := time.Date(2026, 9, 20, 3, 30, 0, 0, time.UTC)
	next2 := c.nextAfter(after)
	want2 := time.Date(2026, 9, 21, 3, 0, 0, 0, time.UTC)
	if !next2.Equal(want2) {
		t.Fatalf("next after 03:30: got %s want %s", next2, want2)
	}
}

func TestCron_NextAfterMidnightMonthly(t *testing.T) {
	c := mustParse(t, "0 0 1 * *")
	base := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	next := c.nextAfter(base)
	want := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Fatalf("next first-of-month rollover: got %s want %s", next, want)
	}
}

func TestCron_NextAfterLeapDay(t *testing.T) {
	c := mustParse(t, "0 4 29 2 *")
	// Feb does not exist every year; the next 29 Feb after 2024 is 2028.
	base := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	next := c.nextAfter(base)
	want := time.Date(2028, 2, 29, 4, 0, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Fatalf("leap-day next: got %s want %s", next, want)
	}
}

func TestCron_NextAfterDowAndDomOR(t *testing.T) {
	// "0 12 13 * 5" runs on the 13th OR any Friday.
	c := mustParse(t, "0 12 13 * 5")
	// 2026-09-20 is a Sunday. The next chance is 2026-09-25 (Friday).
	base := time.Date(2026, 9, 20, 0, 0, 0, 0, time.UTC)
	next := c.nextAfter(base)
	want := time.Date(2026, 9, 25, 12, 0, 0, 0, time.UTC) // Friday
	if !next.Equal(want) {
		t.Fatalf("13-or-Friday: got %s want %s", next, want)
	}
}

func TestCron_NextAfterQuarterHour(t *testing.T) {
	c := mustParse(t, "*/15 * * * *")
	base := time.Date(2026, 9, 20, 2, 31, 0, 0, time.UTC)
	next := c.nextAfter(base)
	want := time.Date(2026, 9, 20, 2, 45, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Fatalf("quarter-hour: got %s want %s", next, want)
	}
}
