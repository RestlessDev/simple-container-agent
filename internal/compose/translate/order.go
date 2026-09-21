// SPDX-License-Identifier: Apache-2.0

package translate

import (
	"fmt"
	"sort"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/compose"
)

// orderServices returns the service names in start order: dependencies
// first, ties broken by name (stable). Unknown dependencies and cycles
// are errors.
func orderServices(p *compose.Project) ([]string, error) {
	known := map[string]bool{}
	for _, s := range p.Services {
		known[s.Name] = true
	}
	// Build the dependency graph.
	indeg := map[string]int{}
	edges := map[string][]string{} // dep -> dependents
	for _, s := range p.Services {
		indeg[s.Name] = 0
	}
	for _, s := range p.Services {
		for dep := range s.DependsOn {
			if !known[dep] {
				return nil, apierr.NewCode(apierr.InvalidCompose,
					fmt.Sprintf("service %q depends on unknown service %q", s.Name, dep))
			}
			indeg[s.Name]++
			edges[dep] = append(edges[dep], s.Name)
		}
	}
	// Kahn's algorithm with a sorted ready set for stable output.
	ready := []string{}
	for name, d := range indeg {
		if d == 0 {
			ready = append(ready, name)
		}
	}
	sort.Strings(ready)
	var out []string
	for len(ready) > 0 {
		name := ready[0]
		ready = ready[1:]
		out = append(out, name)
		for _, dep := range edges[name] {
			indeg[dep]--
			if indeg[dep] == 0 {
				ready = append(ready, dep)
				sort.Strings(ready)
			}
		}
	}
	if len(out) != len(known) {
		cycle := findCycle(p, known)
		return nil, apierr.NewCode(apierr.InvalidCompose,
			fmt.Sprintf("compose cycle: %s", cycle))
	}
	return out, nil
}

// findCycle returns a human-readable cycle among the remaining nodes,
// e.g. "a -> b -> a".
func findCycle(p *compose.Project, known map[string]bool) string {
	// Start from the alphabetically smallest node still in a cycle.
	var start string
	for _, s := range p.Services {
		if known[s.Name] && (start == "" || s.Name < start) {
			start = s.Name
		}
	}
	// Follow dependency edges until a node repeats.
	seen := map[string]bool{}
	path := []string{}
	cur := start
	for !seen[cur] {
		seen[cur] = true
		path = append(path, cur)
		svc := serviceByName(p, cur)
		var next string
		for dep := range svc.DependsOn {
			if known[dep] && (next == "" || dep < next) {
				next = dep
			}
		}
		if next == "" {
			break
		}
		cur = next
	}
	// Trim to the cycle part.
	cycleStart := 0
	for i, n := range path {
		if n == cur {
			cycleStart = i
			break
		}
	}
	cycle := path[cycleStart:]
	cycle = append(cycle, cur)
	out := ""
	for i, n := range cycle {
		if i > 0 {
			out += " -> "
		}
		out += n
	}
	return out
}
