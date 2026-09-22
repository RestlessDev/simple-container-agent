// SPDX-License-Identifier: Apache-2.0

package sys

import (
	"context"
	"fmt"
	"strings"
	"sync"
)

// FakeRunner is a scriptable Runner for tests. Rules are matched by command
// name plus an argument prefix; when several rules match, the one with the
// longest prefix wins. Unmatched commands fail loudly.
type FakeRunner struct {
	mu    sync.Mutex
	Calls []Cmd
	rules []*Rule
}

// Rule is a single scripted behavior registered with FakeRunner.On.
type Rule struct {
	f          *FakeRunner
	name       string
	argsPrefix []string
	once       []scripted
	ret        scripted
}

type scripted struct {
	res Result
	err error
}

// NewFakeRunner returns an empty FakeRunner.
func NewFakeRunner() *FakeRunner { return &FakeRunner{} }

// On registers a rule for commands named name whose args start with
// argsPrefix. It returns the rule so Return/ReturnOnce can be chained.
func (f *FakeRunner) On(name string, argsPrefix ...string) *Rule {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := &Rule{f: f, name: name, argsPrefix: argsPrefix}
	f.rules = append(f.rules, r)
	return r
}

// Return sets the fallback result returned on every match.
func (r *Rule) Return(res Result, err error) *Rule {
	r.f.mu.Lock()
	defer r.f.mu.Unlock()
	r.ret = scripted{res, err}
	return r
}

// ReturnOnce queues a one-shot result. Once results are consumed in order;
// after they run out, the rule falls through to Return.
func (r *Rule) ReturnOnce(res Result, err error) *Rule {
	r.f.mu.Lock()
	defer r.f.mu.Unlock()
	r.once = append(r.once, scripted{res, err})
	return r
}

// Reset clears all recorded calls and rules.
func (f *FakeRunner) Reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Calls = nil
	f.rules = nil
}

// CallsSnapshot returns a copy of the recorded calls, safe to read
// while the runner is used from another goroutine.
func (f *FakeRunner) CallsSnapshot() []Cmd {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Cmd(nil), f.Calls...)
}

// Run records the call, matches a rule, and returns its scripted result.
func (f *FakeRunner) Run(_ context.Context, c Cmd) (Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Calls = append(f.Calls, c)
	rule := f.match(c)
	if rule == nil {
		return Result{}, fmt.Errorf("fake runner: unexpected command %q", argv(c))
	}
	if len(rule.once) > 0 {
		s := rule.once[0]
		rule.once = rule.once[1:]
		return s.res, s.err
	}
	return rule.ret.res, rule.ret.err
}

func (f *FakeRunner) match(c Cmd) *Rule {
	var best *Rule
	for _, r := range f.rules {
		if r.name != c.Name || len(c.Args) < len(r.argsPrefix) {
			continue
		}
		if !prefixEq(c.Args[:len(r.argsPrefix)], r.argsPrefix) {
			continue
		}
		if best == nil || len(r.argsPrefix) > len(best.argsPrefix) {
			best = r
		}
	}
	return best
}

func prefixEq(a, b []string) bool {
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func argv(c Cmd) string {
	return strings.Join(append([]string{c.Name}, c.Args...), " ")
}
