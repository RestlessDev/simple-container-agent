// SPDX-License-Identifier: Apache-2.0

package wireguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/sys"
)

// resolveInterval is how often Run re-resolves the core_endpoint DNS
// name (guide 6.1).
const resolveInterval = 60 * time.Second

// handshakeHealthyWindow is how recent a peer handshake must be for the
// tunnel to count as healthy (guide 6.3).
const handshakeHealthyWindow = 180 * time.Second

// Resolver resolves host names to addresses. net.DefaultResolver
// satisfies it; tests inject answers.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Manager brings up and maintains the agent's WireGuard interface by
// driving the wg and ip binaries through sys.Runner. The private key
// only ever travels on stdin (rendered config), never in argv.
type Manager struct {
	runner   sys.Runner
	clock    sys.Clock
	resolver Resolver
	log      *slog.Logger

	mu            sync.Mutex
	cfg           Config
	mtu           int
	lastEndpoints map[string]string // peer name -> endpoint string last applied
}

// NewManager returns a Manager for cfg. log may be nil (slog.Default).
func NewManager(runner sys.Runner, clock sys.Clock, resolver Resolver, cfg Config, log *slog.Logger) *Manager {
	if log == nil {
		log = slog.Default()
	}
	return &Manager{
		runner:        runner,
		clock:         clock,
		resolver:      resolver,
		log:           log,
		cfg:           cfg,
		lastEndpoints: map[string]string{},
	}
}

// Up brings the tunnel up: refuses on an overlay conflict, creates the
// interface if missing, applies the config with wg setconf (stdin),
// assigns the address, MTU and link state. On failure it rolls back the
// interface it created.
func (m *Manager) Up(ctx context.Context) error {
	m.mu.Lock()
	cfg := m.cfg
	m.mu.Unlock()

	if err := m.checkOverlay(ctx, cfg); err != nil {
		return err
	}

	exists, err := m.linkExists(ctx, cfg.Interface)
	if err != nil {
		return err
	}
	created := false
	if !exists {
		if err := m.run(ctx, sys.Cmd{Name: "ip", Args: []string{"link", "add", cfg.Interface, "type", "wireguard"}}); err != nil {
			return err
		}
		created = true
	}
	rollback := func() {
		if created {
			if err := m.run(ctx, sys.Cmd{Name: "ip", Args: []string{"link", "del", cfg.Interface}}); err != nil {
				m.log.Warn("wireguard: rollback of interface failed", "err", err)
			}
		}
	}

	mtu := cfg.MTU
	if mtu == 0 {
		nicMTU, err := m.nicMTU(ctx)
		if err != nil {
			m.log.Warn("wireguard: cannot read NIC MTU, using 1420", "err", err)
			nicMTU = 0
		}
		mtu = TunnelMTU(nicMTU)
	}
	m.mu.Lock()
	m.mtu = mtu
	m.mu.Unlock()

	resolved, err := m.resolveEndpoints(ctx, cfg)
	if err != nil {
		rollback()
		return err
	}
	conf := RenderWgConf(cfg, resolved)
	if err := m.run(ctx, sys.Cmd{Name: "wg", Args: []string{"setconf", cfg.Interface, "/dev/stdin"}, Stdin: strings.NewReader(conf)}); err != nil {
		rollback()
		return err
	}
	m.mu.Lock()
	m.lastEndpoints = endpointStrings(resolved)
	m.mu.Unlock()

	for _, c := range []sys.Cmd{
		{Name: "ip", Args: []string{"address", "add", cfg.Address.String(), "dev", cfg.Interface}},
		{Name: "ip", Args: []string{"link", "set", "mtu", strconv.Itoa(mtu), "dev", cfg.Interface}},
		{Name: "ip", Args: []string{"link", "set", "up", "dev", cfg.Interface}},
	} {
		if err := m.run(ctx, c); err != nil {
			rollback()
			return err
		}
	}
	return nil
}

// Down removes the interface. A missing interface is success.
func (m *Manager) Down(ctx context.Context) error {
	m.mu.Lock()
	name := m.cfg.Interface
	m.mu.Unlock()
	exists, err := m.linkExists(ctx, name)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	return m.run(ctx, sys.Cmd{Name: "ip", Args: []string{"link", "del", name}})
}

// Run re-resolves the DNS endpoints of peers that have one every 60 s
// and applies a change with wg syncconf (no teardown). A resolve
// failure keeps the current endpoints and logs a warning.
func (m *Manager) Run(ctx context.Context) {
	ticker := m.clock.NewTicker(resolveInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C():
			m.reResolve(ctx)
		}
	}
}

// Reconfigure applies a new desired config (fleet config push): peers
// are added/removed with wg syncconf, never by tearing the tunnel down.
func (m *Manager) Reconfigure(ctx context.Context, cfg Config) error {
	m.mu.Lock()
	m.cfg = cfg
	m.mu.Unlock()
	// The interface must exist for wg syncconf; create it if missing
	// (the register flow applies the first bundle before Up runs).
	exists, err := m.linkExists(ctx, cfg.Interface)
	if err != nil {
		return err
	}
	if !exists {
		if err := m.run(ctx, sys.Cmd{Name: "ip", Args: []string{"link", "add", cfg.Interface, "type", "wireguard"}}); err != nil {
			return err
		}
	}
	resolved, err := m.resolveEndpoints(ctx, cfg)
	if err != nil {
		return err
	}
	conf := RenderWgConf(cfg, resolved)
	if err := m.run(ctx, sys.Cmd{Name: "wg", Args: []string{"syncconf", cfg.Interface, "/dev/stdin"}, Stdin: strings.NewReader(conf)}); err != nil {
		return err
	}
	m.mu.Lock()
	m.lastEndpoints = endpointStrings(resolved)
	m.mu.Unlock()
	return nil
}

// Status returns the tunnel state parsed from `wg show <if> dump`,
// joined with the configured peer names, tunnel IPs and api flags.
func (m *Manager) Status(ctx context.Context) (Status, error) {
	m.mu.Lock()
	cfg := m.cfg
	mtu := m.mtu
	m.mu.Unlock()
	res, err := m.runner.Run(ctx, sys.Cmd{Name: "wg", Args: []string{"show", cfg.Interface, "dump"}})
	if err != nil {
		return Status{}, err
	}
	return parseDump(res.Stdout, cfg, mtu)
}

// MTU returns the effective tunnel MTU (computed during Up when the
// config left it at 0).
func (m *Manager) MTU() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.mtu
}

// ClampMSS reports whether the firewall should clamp TCP MSS on the
// tunnel interface (consumed by tasks 28/29).
func (m *Manager) ClampMSS() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg.ClampMSS
}

// reResolve resolves the DNS endpoints and applies a change with
// syncconf when any endpoint moved.
func (m *Manager) reResolve(ctx context.Context) {
	m.mu.Lock()
	cfg := m.cfg
	m.mu.Unlock()
	resolved, err := m.resolveEndpoints(ctx, cfg)
	if err != nil {
		m.log.Warn("wireguard: re-resolve failed, keeping current endpoints", "err", err)
		return
	}
	m.mu.Lock()
	changed := !mapsEqual(m.lastEndpoints, endpointStrings(resolved))
	m.mu.Unlock()
	if !changed {
		return
	}
	conf := RenderWgConf(cfg, resolved)
	if err := m.run(ctx, sys.Cmd{Name: "wg", Args: []string{"syncconf", cfg.Interface, "/dev/stdin"}, Stdin: strings.NewReader(conf)}); err != nil {
		m.log.Warn("wireguard: syncconf after re-resolve failed", "err", err)
		return
	}
	m.mu.Lock()
	m.lastEndpoints = endpointStrings(resolved)
	m.mu.Unlock()
}

// checkOverlay refuses to bring the tunnel up when the overlay CIDR
// overlaps a local route or interface address (the default route and
// the tunnel interface itself are ignored).
func (m *Manager) checkOverlay(ctx context.Context, cfg Config) error {
	routes, err := m.localRoutes(ctx)
	if err != nil {
		return err
	}
	for _, p := range routes {
		if p.Overlaps(cfg.Overlay) {
			return ErrOverlayConflict
		}
	}
	addrs, err := m.localAddrs(ctx, cfg.Interface)
	if err != nil {
		return err
	}
	for _, p := range addrs {
		if p.Overlaps(cfg.Overlay) {
			return ErrOverlayConflict
		}
	}
	return nil
}

type ipRoute struct {
	Dst string `json:"dst"`
	Dev string `json:"dev"`
}

// localRoutes returns the non-default route destinations.
func (m *Manager) localRoutes(ctx context.Context) ([]netip.Prefix, error) {
	res, err := m.runner.Run(ctx, sys.Cmd{Name: "ip", Args: []string{"-j", "route", "show"}})
	if err != nil {
		return nil, err
	}
	var routes []ipRoute
	if err := json.Unmarshal(res.Stdout, &routes); err != nil {
		return nil, fmt.Errorf("wireguard: parse ip -j route: %w", err)
	}
	var out []netip.Prefix
	for _, r := range routes {
		if r.Dst == "" || r.Dst == "default" {
			continue
		}
		if p, err := netip.ParsePrefix(r.Dst); err == nil {
			out = append(out, p)
		}
	}
	return out, nil
}

type ipAddr struct {
	Ifname   string `json:"ifname"`
	AddrInfo []struct {
		Local     string `json:"local"`
		PrefixLen int    `json:"prefixlen"`
	} `json:"addr_info"`
}

// localAddrs returns the interface addresses, ignoring the tunnel
// interface itself.
func (m *Manager) localAddrs(ctx context.Context, iface string) ([]netip.Prefix, error) {
	res, err := m.runner.Run(ctx, sys.Cmd{Name: "ip", Args: []string{"-j", "addr", "show"}})
	if err != nil {
		return nil, err
	}
	var addrs []ipAddr
	if err := json.Unmarshal(res.Stdout, &addrs); err != nil {
		return nil, fmt.Errorf("wireguard: parse ip -j addr: %w", err)
	}
	var out []netip.Prefix
	for _, a := range addrs {
		if a.Ifname == iface {
			continue
		}
		for _, info := range a.AddrInfo {
			if info.Local == "" {
				continue
			}
			if ip, err := netip.ParseAddr(info.Local); err == nil {
				out = append(out, netip.PrefixFrom(ip, info.PrefixLen))
			}
		}
	}
	return out, nil
}

// nicMTU reads the MTU of the default-route NIC.
func (m *Manager) nicMTU(ctx context.Context) (int, error) {
	res, err := m.runner.Run(ctx, sys.Cmd{Name: "ip", Args: []string{"-j", "route", "show", "default"}})
	if err != nil {
		return 0, err
	}
	var routes []ipRoute
	if err := json.Unmarshal(res.Stdout, &routes); err != nil {
		return 0, fmt.Errorf("wireguard: parse default route: %w", err)
	}
	if len(routes) == 0 || routes[0].Dev == "" {
		return 0, errors.New("no default route")
	}
	res, err = m.runner.Run(ctx, sys.Cmd{Name: "ip", Args: []string{"-j", "link", "show", "dev", routes[0].Dev}})
	if err != nil {
		return 0, err
	}
	var links []struct {
		Ifname string `json:"ifname"`
		MTU    int    `json:"mtu"`
	}
	if err := json.Unmarshal(res.Stdout, &links); err != nil {
		return 0, fmt.Errorf("wireguard: parse link: %w", err)
	}
	if len(links) == 0 {
		return 0, fmt.Errorf("no link for %s", routes[0].Dev)
	}
	return links[0].MTU, nil
}

// resolveEndpoints resolves the DNS names in peer endpoints, preferring
// IPv4, and returns peer name -> address:port. IP-literal endpoints are
// parsed without touching the resolver.
func (m *Manager) resolveEndpoints(ctx context.Context, cfg Config) (map[string]netip.AddrPort, error) {
	resolved := map[string]netip.AddrPort{}
	for _, p := range cfg.Peers {
		if p.Endpoint == "" {
			continue
		}
		host, portStr, err := net.SplitHostPort(p.Endpoint)
		if err != nil {
			return nil, fmt.Errorf("wireguard: bad endpoint %q: %w", p.Endpoint, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return nil, fmt.Errorf("wireguard: bad endpoint %q: %w", p.Endpoint, err)
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			resolved[p.Name] = netip.AddrPortFrom(ip, uint16(port))
			continue
		}
		addrs, err := m.resolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("wireguard: resolve %s: %w", host, err)
		}
		ip := preferIPv4(addrs)
		if !ip.IsValid() {
			return nil, fmt.Errorf("wireguard: no address for %s", host)
		}
		resolved[p.Name] = netip.AddrPortFrom(ip, uint16(port))
	}
	return resolved, nil
}

// preferIPv4 returns the first IPv4 address, or the first address when
// none is IPv4.
func preferIPv4(addrs []netip.Addr) netip.Addr {
	for _, a := range addrs {
		if a.Is4() {
			return a
		}
	}
	if len(addrs) > 0 {
		return addrs[0]
	}
	return netip.Addr{}
}

// linkExists reports whether the interface exists (ip link show exit 0).
func (m *Manager) linkExists(ctx context.Context, name string) (bool, error) {
	res, err := m.runner.Run(ctx, sys.Cmd{Name: "ip", Args: []string{"link", "show", name}})
	if err != nil {
		return false, err
	}
	return res.ExitCode == 0, nil
}

// run executes a command and fails on error or non-zero exit.
func (m *Manager) run(ctx context.Context, c sys.Cmd) error {
	res, err := m.runner.Run(ctx, c)
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("%s: exit %d: %s", strings.Join(append([]string{c.Name}, c.Args...), " "), res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}
	return nil
}

func endpointStrings(resolved map[string]netip.AddrPort) map[string]string {
	out := make(map[string]string, len(resolved))
	for k, v := range resolved {
		out[k] = v.String()
	}
	return out
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}
