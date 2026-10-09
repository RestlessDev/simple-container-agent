// SPDX-License-Identifier: Apache-2.0

package firewall

import (
	"fmt"
	"hash/fnv"
	"net/netip"
	"sort"
	"strings"
)

// Render produces the complete nftables ruleset for table inet scagent
// from the model. It is a pure function: no I/O, deterministic output,
// and it returns nil output on any validation error (no partial rules).
func Render(m Model) ([]byte, error) {
	if err := m.validate(); err != nil {
		return nil, err
	}
	// Defensive sort: the caller may pass any order.
	deployments := append([]Deployment(nil), m.Deployments...)
	sort.Slice(deployments, func(i, j int) bool { return deployments[i].DeploymentID < deployments[j].DeploymentID })
	groups := append([]Group(nil), m.Groups...)
	sort.Slice(groups, func(i, j int) bool { return groups[i].Name < groups[j].Name })

	names := make([]string, 0, len(deployments)+len(groups))
	for _, d := range deployments {
		names = append(names, d.DeploymentID)
	}
	for _, g := range groups {
		names = append(names, g.Name)
	}
	san := sanitizeAll(names)

	var b strings.Builder
	if m.Mode == "direct" {
		b.WriteString("# direct mode: proxy source addresses are not cryptographically bound (guide 6.5)\n")
	}
	// Atomic replace idiom: declare the table so delete cannot fail on
	// first run, then delete, then define. nft -f applies the whole file
	// as one transaction: no window without rules.
	b.WriteString("table inet scagent\n")
	b.WriteString("delete table inet scagent\n")
	b.WriteString("table inet scagent {\n")

	// Proxy-group member sets, one per (group, family); used by tcp AND
	// udp rules)Skip.
	for _, g := range groups {
		v4, v6 := splitByFamily(g.Members)
		writeSet(&b, "grp_"+san[g.Name]+"_4", "ipv4_addr", v4)
		writeSet(&b, "grp_"+san[g.Name]+"_6", "ipv6_addr", v6)
	}
	// API and SSH source sets.
	api4, api6 := splitPrefixes(m.APIAllowed)
	writeSet(&b, "api_4", "ipv4_addr", api4)
	writeSet(&b, "api_6", "ipv6_addr", api6)
	ssh4, ssh6 := splitPrefixes(m.SSHAllowed)
	writeSet(&b, "ssh_4", "ipv4_addr", ssh4)
	writeSet(&b, "ssh_6", "ipv6_addr", ssh6)
	// Convenience set of all published TCP host ports.
	var pubTCP []int
	for _, d := range deployments {
		for _, pr := range d.Ports {
			if pr.Proto == "tcp" {
				pubTCP = append(pubTCP, pr.HostPort)
			}
		}
	}
	if len(pubTCP) > 0 {
		sort.Ints(pubTCP)
		pubTCP = dedupInts(pubTCP)
		var elems []string
		for _, p := range pubTCP {
			elems = append(elems, fmt.Sprintf("%d", p))
		}
		fmt.Fprintf(&b, "  set pub_tcp { type inet_service; elements = { %s } }\n", strings.Join(elems, ", "))
	}

	writeInputChain(&b, m, deployments)
	writeForwardChain(&b, m, deployments, san)
	for _, d := range deployments {
		writeDepChain(&b, m, d, san)
	}

	b.WriteString("}\n")
	return []byte(b.String()), nil
}

// writeSet writes one named set. An empty element list omits the
// elements line (nft refuses `elements = { }`); rules referencing the
// set then match nothing, which is the fail-closed empty-group case.
// The trailing semicolon before the closing brace is required by nft
// for an empty set (1.0.9 rejects `flags interval }`).
func writeSet(b *strings.Builder, name, typ string, elems []string) {
	if len(elems) == 0 {
		fmt.Fprintf(b, "  set %s { type %s; flags interval; }\n", name, typ)
		return
	}
	fmt.Fprintf(b, "  set %s { type %s; flags interval; elements = { %s } }\n", name, typ, strings.Join(elems, ", "))
}

// writeInputChain emits the input chain: default-deny inbound with the
// loopback, established/related, ICMP, API, WireGuard, SSH and
// container-to-host rules.
func writeInputChain(b *strings.Builder, m Model, deployments []Deployment) {
	b.WriteString("  chain input {\n")
	b.WriteString("    type filter hook input priority -5; policy accept;\n")
	b.WriteString("    ct state established,related accept\n")
	b.WriteString("    iifname \"lo\" accept\n")
	b.WriteString("    icmp type { echo-request, echo-reply } accept\n")
	b.WriteString("    icmpv6 type { echo-request, echo-reply } accept\n")
	if m.Mode == "wireguard" {
		// The API port is accepted only on the tunnel interface and only
		// from peers with api:true; everything else from the tunnel is
		// dropped (a spoofed source from a public interface must not
		// match a proxy source set).
		if hasV4(m.APIAllowed) {
			fmt.Fprintf(b, "    iifname %q tcp dport %d ip saddr @api_4 accept\n", m.TunnelInterface, m.APIPort)
		}
		if hasV6(m.APIAllowed) {
			fmt.Fprintf(b, "    iifname %q tcp dport %d ip6 saddr @api_6 accept\n", m.TunnelInterface, m.APIPort)
		}
		b.WriteString("    iifname \"wg-sca\" counter drop\n")
	} else {
		// Direct mode: the API port is accepted from api_sources on any
		// interface.
		if hasV4(m.APIAllowed) {
			fmt.Fprintf(b, "    tcp dport %d ip saddr @api_4 accept\n", m.APIPort)
		}
		if hasV6(m.APIAllowed) {
			fmt.Fprintf(b, "    tcp dport %d ip6 saddr @api_6 accept\n", m.APIPort)
		}
	}
	if m.Mode == "wireguard" && m.WGPort > 0 {
		fmt.Fprintf(b, "    udp dport %d accept\n", m.WGPort)
	}
	if hasV4(m.SSHAllowed) {
		fmt.Fprintf(b, "    tcp dport %d ip saddr @ssh_4 accept\n", m.SSHPort)
	}
	if hasV6(m.SSHAllowed) {
		fmt.Fprintf(b, "    tcp dport %d ip6 saddr @ssh_6 accept\n", m.SSHPort)
	}
	// Containers cannot reach the host's services: only DNS and
	// established/related (already accepted above) are allowed from a
	// deployment bridge. An empty Bridge (unknown interface) skips these
	// rules; the builder falls back to subnet matching.
	for _, d := range deployments {
		if d.Bridge == "" {
			continue
		}
		fmt.Fprintf(b, "    iifname %q udp dport 53 accept\n", d.Bridge)
		fmt.Fprintf(b, "    iifname %q tcp dport 53 accept\n", d.Bridge)
		fmt.Fprintf(b, "    iifname %q counter drop\n", d.Bridge)
	}
	b.WriteString("    counter drop\n")
	b.WriteString("  }\n")
}

// writeForwardChain emits the forward chain: per-deployment jumps for
// egress (iifname bridge) and for published-port traffic (post-DNAT
// daddr in the deployment's subnets), then a fail-closed drop.
func writeForwardChain(b *strings.Builder, m Model, deployments []Deployment, san map[string]string) {
	b.WriteString("  chain forward {\n")
	b.WriteString("    type filter hook forward priority -5; policy accept;\n")
	b.WriteString("    ct state established,related accept\n")
	for _, d := range deployments {
		if d.Bridge != "" {
			fmt.Fprintf(b, "    iifname %q jump dep_%s\n", d.Bridge, san[d.DeploymentID])
		}
		for _, s := range d.Subnets {
			if s.Addr().Is4() {
				fmt.Fprintf(b, "    ip daddr %s jump dep_%s\n", s, san[d.DeploymentID])
			} else {
				fmt.Fprintf(b, "    ip6 daddr %s jump dep_%s\n", s, san[d.DeploymentID])
			}
		}
	}
	b.WriteString("    counter drop\n")
	b.WriteString("  }\n")
}

// writeDepChain emits one deployment chain: published-port accepts from
// the proxy groups (matched pre-DNAT via ct original proto-dst), egress
// blocks (RFC1918, link-local/metadata, ULA), the egress verdict, and a
// fail-closed counter drop.
func writeDepChain(b *strings.Builder, m Model, d Deployment, san map[string]string) {
	fmt.Fprintf(b, "  chain dep_%s {\n", san[d.DeploymentID])
	fmt.Fprintf(b, "    # dep %s\n", d.DeploymentID)
	// Published ports: reachable only from the union of the named proxy
	// groups. In wireguard mode the source must arrive on the tunnel
	// interface; in direct mode only the (forgeable) source address is
	// constrained.
	for _, pr := range d.Ports {
		for _, g := range pr.Groups {
			if _, ok := san[g]; !ok {
				continue // unknown group: the port allows nothing
			}
			if m.Mode == "wireguard" {
				fmt.Fprintf(b, "    iifname %q ip saddr @grp_%s_4 meta l4proto %s ct original proto-dst %d accept\n", m.TunnelInterface, san[g], pr.Proto, pr.HostPort)
				fmt.Fprintf(b, "    iifname %q ip6 saddr @grp_%s_6 meta l4proto %s ct original proto-dst %d accept\n", m.TunnelInterface, san[g], pr.Proto, pr.HostPort)
			} else {
				fmt.Fprintf(b, "    ip saddr @grp_%s_4 meta l4proto %s ct original proto-dst %d accept\n", san[g], pr.Proto, pr.HostPort)
				fmt.Fprintf(b, "    ip6 saddr @grp_%s_6 meta l4proto %s ct original proto-dst %d accept\n", san[g], pr.Proto, pr.HostPort)
			}
		}
	}
	// Egress controls: block the host's own networks, cloud metadata and
	// link-local, and RFC1918/ULA so tenants cannot scan the VPC or the
	// WireGuard overlay (10.77.0.0/16 is inside 10.0.0.0/8).
	for _, s := range d.Subnets {
		if s.Addr().Is4() {
			fmt.Fprintf(b, "    ip saddr %s ip daddr 10.0.0.0/8 counter drop\n", s)
			fmt.Fprintf(b, "    ip saddr %s ip daddr 172.16.0.0/12 counter drop\n", s)
			fmt.Fprintf(b, "    ip saddr %s ip daddr 192.168.0.0/16 counter drop\n", s)
			fmt.Fprintf(b, "    ip saddr %s ip daddr 169.254.0.0/16 counter drop\n", s)
		} else {
			fmt.Fprintf(b, "    ip6 saddr %s ip6 daddr fd00::/8 counter drop\n", s)
			fmt.Fprintf(b, "    ip6 saddr %s ip6 daddr fe80::/10 counter drop\n", s)
		}
	}
	// Egress verdict: internet allowed unless network.egress is "none".
	if d.EgressAllowed {
		for _, s := range d.Subnets {
			if s.Addr().Is4() {
				fmt.Fprintf(b, "    ip saddr %s accept\n", s)
			} else {
				fmt.Fprintf(b, "    ip6 saddr %s accept\n", s)
			}
		}
	}
	b.WriteString("    counter drop\n")
	b.WriteString("  }\n")
}

// splitByFamily splits members into formatted v4 and v6 element lists.
func splitByFamily(members []Member) (v4, v6 []string) {
	var p4, p6 []netip.Prefix
	for _, mem := range members {
		if mem.Prefix.Addr().Is4() {
			p4 = append(p4, mem.Prefix)
		} else {
			p6 = append(p6, mem.Prefix)
		}
	}
	return formatPrefixes(p4), formatPrefixes(p6)
}

// splitPrefixes splits prefixes into formatted v4 and v6 element lists.
func splitPrefixes(prefixes []netip.Prefix) (v4, v6 []string) {
	var p4, p6 []netip.Prefix
	for _, p := range prefixes {
		if p.Addr().Is4() {
			p4 = append(p4, p)
		} else {
			p6 = append(p6, p)
		}
	}
	return formatPrefixes(p4), formatPrefixes(p6)
}

// formatPrefixes sorts, dedupes and formats prefixes for a set elements
// line. A single-address prefix renders without its /32 or /128 mask.
func formatPrefixes(prefixes []netip.Prefix) []string {
	seen := make(map[string]bool, len(prefixes))
	var out []string
	for _, p := range prefixes {
		var s string
		if p.IsSingleIP() {
			s = p.Addr().String()
		} else {
			s = p.String()
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func hasV4(prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Addr().Is4() {
			return true
		}
	}
	return false
}

func hasV6(prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Addr().Is6() {
			return true
		}
	}
	return false
}

func dedupInts(in []int) []int {
	var out []int
	for i, v := range in {
		if i > 0 && in[i-1] == v {
			continue
		}
		out = append(out, v)
	}
	return out
}

// sanitizeAll maps every original name to a unique identifier safe for
// nft (charset [a-z0-9_]). When two names sanitize to the same string,
// a short hash of the original is appended to each.
func sanitizeAll(names []string) map[string]string {
	base := make(map[string]string, len(names))
	for _, n := range names {
		base[n] = sanitize(n)
	}
	bySan := make(map[string][]string)
	for _, n := range names {
		bySan[base[n]] = append(bySan[base[n]], n)
	}
	for san, origs := range bySan {
		if len(origs) > 1 {
			for _, o := range origs {
				base[o] = san + "_" + hash4(o)
			}
		}
	}
	return base
}

// sanitize maps a name to [a-z0-9_], lowercasing and replacing '-'.
func sanitize(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_':
			b.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			b.WriteRune(r + ('a' - 'A'))
		default:
			b.WriteRune('_')
		}
	}
	return b.String()
}

// hash4 is a short deterministic hash of a name, used to disambiguate
// sanitized identifiers.
func hash4(s string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(s))
	return fmt.Sprintf("%x", h.Sum32())[:4]
}
