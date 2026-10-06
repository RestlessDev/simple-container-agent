// SPDX-License-Identifier: Apache-2.0

package backup

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// cron is a parsed 5-field cron expression evaluated in UTC (guide §16.4).
// Fields: minute hour day-of-month month day-of-week. Supports *, lists,
// ranges, steps (*/N, a-b/N and N/M), and 0-7 day-of-week with 0 and 7 both
// meaning Sunday. No seconds field, no names, no @-shorthand.
type cron struct {
	minute  map[int]bool
	hour    map[int]bool
	dom     map[int]bool // -1 = "*" (dom and dow both wildcard is a plain all)
	month   map[int]bool
	dow     map[int]bool // 0..6 (converted from 0-7 input, 7 -> 0)
	domStar bool
}

// parseCron parses a 5-field cron expression.
func parseCron(expr string) (*cron, error) {
	fields := strings.Fields(expr)
	if len(fields) != 5 {
		return nil, fmt.Errorf("cron: expected 5 fields, got %d", len(fields))
	}
	c := &cron{}

	minutes, err := parseField(fields[0], 0, 59)
	if err != nil {
		return nil, fmt.Errorf("cron minute: %w", err)
	}
	hours, err := parseField(fields[1], 0, 23)
	if err != nil {
		return nil, fmt.Errorf("cron hour: %w", err)
	}
	dom, domStar, err := parseDom(fields[2])
	if err != nil {
		return nil, fmt.Errorf("cron day-of-month: %w", err)
	}
	months, err := parseField(fields[3], 1, 12)
	if err != nil {
		return nil, fmt.Errorf("cron month: %w", err)
	}
	dow, err := parseDow(fields[4])
	if err != nil {
		return nil, fmt.Errorf("cron day-of-week: %w", err)
	}

	c.minute, c.hour, c.dom, c.month, c.dow = minutes, hours, dom, months, dow
	c.domStar = domStar
	return c, nil
}

// parseField parses a single *-or-number-or-list-or-range(-step) field.
func parseField(s string, min, max int) (map[int]bool, error) {
	out := map[int]bool{}
	if s == "*" {
		for i := min; i <= max; i++ {
			out[i] = true
		}
		return out, nil
	}
	for _, part := range strings.Split(s, ",") {
		if err := parseItem(part, min, max, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func parseItem(item string, min, max int, out map[int]bool) error {
	base := item
	step := 1
	if i := strings.IndexByte(item, '/'); i >= 0 {
		base = item[:i]
		var err error
		step, err = strconv.Atoi(item[i+1:])
		if err != nil || step < 1 {
			return fmt.Errorf("bad step %q", item[i+1:])
		}
	}
	if base == "*" {
		start := min
		for start <= max {
			out[start] = true
			start += step
		}
		return nil
	}
	var lo, hi int
	if i := strings.IndexByte(base, '-'); i >= 0 {
		var err error
		lo, err = strconv.Atoi(base[:i])
		if err != nil {
			return fmt.Errorf("bad range %q", base)
		}
		hi, err = strconv.Atoi(base[i+1:])
		if err != nil {
			return fmt.Errorf("bad range %q", base)
		}
	} else {
		v, err := strconv.Atoi(base)
		if err != nil {
			return fmt.Errorf("bad value %q", base)
		}
		lo, hi = v, v
	}
	if lo < min || hi > max || lo > hi {
		return fmt.Errorf("value out of range %d-%d", min, max)
	}
	for v := lo; v <= hi; v += step {
		out[v] = true
	}
	return nil
}

func parseDow(s string) (map[int]bool, error) {
	// Day-of-week 0-7, 7 == 0 (Sunday).
	raw, err := parseField(s, 0, 7)
	if err != nil {
		return nil, err
	}
	out := map[int]bool{}
	for v := range raw {
		if v == 7 {
			out[0] = true
		} else {
			out[v] = true
		}
	}
	return out, nil
}

func parseDom(s string) (map[int]bool, bool, error) {
	m, err := parseField(s, 1, 31)
	return m, s == "*", err
}

// matchesDOM returns true if day-of-month matches, honouring the star
// semantics: if both dom and dow are restricted (non-star), a match on
// *either* is enough; if one is star, that one is just "any".
func matchesDOM(d *cron, day, weekday int) bool {
	domOK := d.domStar || d.dom[day]
	dowOK := len(d.dow) == 7 || d.dow[weekday]
	if d.domStar && len(d.dow) == 7 {
		return true
	}
	// Both restricted: OR. One restricted (star): the other controls.
	if d.domStar {
		return dowOK
	}
	if len(d.dow) == 7 {
		return domOK
	}
	return domOK || dowOK
}

// nextAfter returns the next activation strictly after t, in UTC.
func (c *cron) nextAfter(t time.Time) time.Time {
	t = t.UTC()
	// Search minute-by-minute; a 5-year look-ahead covers leap-day and
	// sparse month/gap schedules.
	for i := 0; i < 60*24*366*5; i++ {
		t = t.Add(1 * time.Minute)
		if c.minute[t.Minute()] && c.hour[t.Hour()] && c.month[int(t.Month())] && matchesDOM(c, t.Day(), int(t.Weekday())) {
			return t
		}
	}
	return time.Time{}
}
