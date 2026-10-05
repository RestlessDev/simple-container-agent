// SPDX-License-Identifier: Apache-2.0

package fleet

import (
	"context"
	"net/netip"
	"sort"

	"github.com/RestlessDev/simple-container-agent/internal/firewall"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Groups implements firewall.GroupSource (task 29): the RESOLVED state
// of the applied bundle — the mode (data_path), the proxy groups as
// member sets (wireguard peers -> tunnel_ip/32, direct {cidr}/{host} ->
// resolved prefixes), and the API sources (peers with api:true in
// wireguard mode, api_sources in direct mode). The same member set
// applies to tcp and udp ports; an empty group allows nothing.
func (m *Manager) Groups(ctx context.Context) (firewall.FleetNetwork, error) {
	raw, ok, err := m.Store.Bundle(ctx)
	if err != nil {
		return firewall.FleetNetwork{}, err
	}
	if !ok {
		return firewall.FleetNetwork{}, nil
	}
	b, err := apitypes.ParseSignedBundle(raw)
	if err != nil {
		return firewall.FleetNetwork{}, err
	}
	fn := firewall.FleetNetwork{Mode: b.DataPath}
	names := make([]string, 0, len(b.ProxyGroups))
	for name := range b.ProxyGroups {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		g := firewall.Group{Name: name}
		for _, e := range b.ProxyGroups[name] {
			switch {
			case e.TunnelIP != "":
				ip, err := netip.ParseAddr(e.TunnelIP)
				if err != nil {
					continue
				}
				g.Members = append(g.Members, firewall.Member{
					Label:  e.Name,
					Prefix: netip.PrefixFrom(ip, 32),
				})
			case e.CIDR != "":
				p, err := netip.ParsePrefix(e.CIDR)
				if err != nil {
					continue
				}
				g.Members = append(g.Members, firewall.Member{Label: e.CIDR, Prefix: p})
			case e.Host != "":
				for _, ip := range m.resolver.resolve(ctx, e.Host) {
					g.Members = append(g.Members, firewall.Member{
						Label:  e.Host,
						Prefix: netip.PrefixFrom(ip, ip.BitLen()),
					})
				}
			}
		}
		g.Members = dedupMembers(g.Members)
		fn.Groups = append(fn.Groups, g)
	}
	switch b.DataPath {
	case "wireguard":
		// API is reachable only from peers with api:true.
		for _, entries := range b.ProxyGroups {
			for _, e := range entries {
				if e.API && e.TunnelIP != "" {
					if ip, err := netip.ParseAddr(e.TunnelIP); err == nil {
						fn.APIAllowed = append(fn.APIAllowed, netip.PrefixFrom(ip, 32))
					}
				}
			}
		}
	case "direct":
		for _, src := range b.APISources {
			if p, err := netip.ParsePrefix(src.CIDR); err == nil {
				fn.APIAllowed = append(fn.APIAllowed, p)
			}
		}
	}
	fn.APIAllowed = dedupPrefixes(fn.APIAllowed)
	return fn, nil
}

// dedupMembers removes duplicate members (same prefix) keeping the
// first label, and sorts by prefix.
func dedupMembers(members []firewall.Member) []firewall.Member {
	sort.Slice(members, func(i, j int) bool {
		return members[i].Prefix.String() < members[j].Prefix.String()
	})
	out := members[:0]
	for _, m := range members {
		if len(out) > 0 && out[len(out)-1].Prefix == m.Prefix {
			continue
		}
		out = append(out, m)
	}
	return out
}

// dedupPrefixes removes duplicate prefixes and sorts.
func dedupPrefixes(ps []netip.Prefix) []netip.Prefix {
	sort.Slice(ps, func(i, j int) bool { return ps[i].String() < ps[j].String() })
	out := ps[:0]
	for _, p := range ps {
		if len(out) > 0 && out[len(out)-1] == p {
			continue
		}
		out = append(out, p)
	}
	return out
}
