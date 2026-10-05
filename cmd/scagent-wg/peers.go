// SPDX-License-Identifier: Apache-2.0

// Command scagent-wg is the WireGuard sidecar for the core deployment
// (guide §4.3). It owns the core's wg0 interface inside its own network
// namespace and reconciles peers.d/*.conf with `wg syncconf` every poll
// interval. The agent side of the tunnel is wg-sca.
package main

import (
	"bufio"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// peer is one parsed [Peer] stanza from a peers.d file.
type peer struct {
	PublicKey           string
	AllowedIPs          []netip.Prefix
	PersistentKeepalive int
}

// parsePeerFile parses a wg-quick [Peer] file (guide §4.3). It returns an
// error if the file is malformed. Multiple [Peer] stanzas in one file are
// rejected (one peer per file).
func parsePeerFile(path string) (peer, error) {
	f, err := os.Open(path)
	if err != nil {
		return peer{}, err
	}
	defer f.Close()

	var p peer
	sc := bufio.NewScanner(f)
	inPeer := false
	seenPeer := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line == "[Peer]" {
			if seenPeer {
				return peer{}, errors.New("multiple [Peer] stanzas in one file")
			}
			seenPeer = true
			inPeer = true
			continue
		}
		if strings.HasPrefix(line, "[") {
			inPeer = false
			continue
		}
		if !inPeer {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return peer{}, fmt.Errorf("malformed line %q", line)
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		switch key {
		case "PublicKey":
			if val == "" {
				return peer{}, errors.New("empty PublicKey")
			}
			p.PublicKey = val
		case "AllowedIPs":
			ips, err := parseAllowedIPs(val)
			if err != nil {
				return peer{}, err
			}
			p.AllowedIPs = ips
		case "PersistentKeepalive":
			var n int
			if _, err := fmt.Sscanf(val, "%d", &n); err != nil {
				return peer{}, fmt.Errorf("bad PersistentKeepalive %q", val)
			}
			p.PersistentKeepalive = n
		case "Endpoint":
			return peer{}, errors.New("Endpoint is not allowed in agent peer files")
		}
	}
	if err := sc.Err(); err != nil {
		return peer{}, err
	}
	if !seenPeer {
		return peer{}, errors.New("no [Peer] stanza")
	}
	if p.PublicKey == "" {
		return peer{}, errors.New("missing PublicKey")
	}
	if len(p.AllowedIPs) == 0 {
		return peer{}, errors.New("missing AllowedIPs")
	}
	return p, nil
}

// parseAllowedIPs parses a comma-separated list of CIDRs, requiring each to
// be a single host /32 (guide §4.3: AllowedIPs is exactly the agent's
// tunnel /32).
func parseAllowedIPs(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("bad CIDR %q", part)
		}
		if p.Bits() != 32 {
			return nil, fmt.Errorf("AllowedIPs %q is not a single host /32", part)
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, errors.New("empty AllowedIPs")
	}
	return out, nil
}

// peerKey identifies a peer by its public key.
func (p peer) key() string { return p.PublicKey }

// renderSyncConf renders the full wg config for `wg syncconf`: the
// [Interface] block plus every [Peer]. Peers are sorted by public key for a
// stable output.
func renderSyncConf(privKey string, listenPort int, peers []peer) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nListenPort = %d\n\n", privKey, listenPort)
	sorted := append([]peer(nil), peers...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].key() < sorted[j].key() })
	for _, p := range sorted {
		fmt.Fprintf(&b, "[Peer]\nPublicKey = %s\n", p.PublicKey)
		ips := make([]string, len(p.AllowedIPs))
		for i, ip := range p.AllowedIPs {
			ips[i] = ip.String()
		}
		fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(ips, ", "))
		if p.PersistentKeepalive > 0 {
			fmt.Fprintf(&b, "PersistentKeepalive = %d\n", p.PersistentKeepalive)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// peerSetKey returns a stable string identifying the desired peer set, used
// to decide whether `wg syncconf` needs to run.
func peerSetKey(peers []peer) string {
	sorted := append([]peer(nil), peers...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].key() < sorted[j].key() })
	var b strings.Builder
	for _, p := range sorted {
		fmt.Fprintf(&b, "%s|%s|%d;", p.key(), allowedIPsString(p.AllowedIPs), p.PersistentKeepalive)
	}
	return b.String()
}

func allowedIPsString(ips []netip.Prefix) string {
	parts := make([]string, len(ips))
	for i, ip := range ips {
		parts[i] = ip.String()
	}
	return strings.Join(parts, ",")
}

// readPeersDir reads all *.conf files in dir (ignoring dotfiles and
// non-.conf), parses each, and returns the valid peers keyed by filename
// plus a map of filename -> error for files that failed to parse. A file
// that fails to parse keeps its previous peer (handled by the caller).
func readPeersDir(dir string) (map[string]peer, map[string]error, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	peers := map[string]peer{}
	bad := map[string]error{}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".conf") {
			continue
		}
		p, err := parsePeerFile(filepath.Join(dir, name))
		if err != nil {
			bad[name] = err
			continue
		}
		peers[name] = p
	}
	return peers, bad, nil
}
