// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log"
	"maps"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/sys"
)

// config holds the sidecar's runtime configuration.
type config struct {
	Interface  string
	ListenPort int
	KeyDir     string
	Address    netip.Prefix
	PeersDir   string
	Poll       time.Duration
	MTU        int
}

func main() {
	cfg, err := parseFlags(os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		log.Fatalf("scagent-wg: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, cfg, sys.NewExecRunner(), sys.RealClock{}); err != nil {
		log.Fatalf("scagent-wg: %v", err)
	}
}

func parseFlags(args []string) (config, error) {
	var cfg config
	fs := flag.NewFlagSet("scagent-wg", flag.ContinueOnError)
	fs.StringVar(&cfg.Interface, "interface", "wg0", "WireGuard interface inside the sidecar")
	fs.IntVar(&cfg.ListenPort, "listen-port", 51820, "WireGuard listen port")
	fs.StringVar(&cfg.KeyDir, "key-dir", "/var/lib/scagent-wg", "directory for private.key / public.key")
	addrStr := fs.String("address", "", "the core's tunnel IP, e.g. 10.77.1.5/16 (env SCA_WG_ADDRESS)")
	fs.StringVar(&cfg.PeersDir, "peers-dir", "/etc/scagent-wg/peers.d", "directory of peer files")
	fs.DurationVar(&cfg.Poll, "poll", 2*time.Second, "peer reconciliation interval")
	fs.IntVar(&cfg.MTU, "mtu", 1380, "interface MTU")
	if err := fs.Parse(args); err != nil {
		return config{}, err
	}

	if *addrStr == "" {
		*addrStr = os.Getenv("SCA_WG_ADDRESS")
	}
	if *addrStr == "" {
		return config{}, errors.New("--address (or SCA_WG_ADDRESS) is required")
	}
	prefix, err := netip.ParsePrefix(*addrStr)
	if err != nil {
		return config{}, fmt.Errorf("bad --address %q: %w", *addrStr, err)
	}
	cfg.Address = prefix
	return cfg, nil
}

// run brings up the interface and runs the reconciliation loop until ctx is
// cancelled.
func run(ctx context.Context, cfg config, runner sys.Runner, clk sys.Clock) error {
	if err := ensureKeys(cfg.KeyDir); err != nil {
		return err
	}
	if err := bringUpInterface(ctx, runner, cfg); err != nil {
		return err
	}
	return syncLoop(ctx, cfg, runner, clk)
}

// ensureKeys creates private.key (0600) if absent and writes public.key
// (0644) on every start.
func ensureKeys(keyDir string) error {
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return err
	}
	privPath := filepath.Join(keyDir, "private.key")
	pubPath := filepath.Join(keyDir, "public.key")
	if _, err := os.Stat(privPath); os.IsNotExist(err) {
		// Generate a new keypair.
		priv, pub, err := genKeypair()
		if err != nil {
			return err
		}
		if err := os.WriteFile(privPath, priv, 0o600); err != nil {
			return err
		}
		if err := os.WriteFile(pubPath, pub, 0o644); err != nil {
			return err
		}
		return nil
	} else if err != nil {
		return err
	}
	// private.key exists; derive and write public.key.
	priv, err := os.ReadFile(privPath)
	if err != nil {
		return err
	}
	pub, err := derivePublicKey(priv)
	if err != nil {
		return err
	}
	return os.WriteFile(pubPath, pub, 0o644)
}

// bringUpInterface creates the interface if it does not exist and configures
// address, MTU and up. It is idempotent.
func bringUpInterface(ctx context.Context, runner sys.Runner, cfg config) error {
	// Check whether the interface already exists.
	res, err := runner.Run(ctx, sys.Cmd{Name: "ip", Args: []string{"link", "show", cfg.Interface}})
	if err != nil {
		return fmt.Errorf("ip link show: %w", err)
	}
	if res.ExitCode != 0 {
		// Create it.
		if err := mustRun(ctx, runner, "ip", "link", "add", cfg.Interface, "type", "wireguard"); err != nil {
			return err
		}
	}
	// Configure address, MTU, up.
	cmds := [][]string{
		{"address", "replace", cfg.Address.String(), "dev", cfg.Interface},
		{"link", "set", "mtu", fmt.Sprint(cfg.MTU), "dev", cfg.Interface},
		{"link", "set", "up", "dev", cfg.Interface},
	}
	for _, args := range cmds {
		if err := mustRun(ctx, runner, "ip", args...); err != nil {
			return err
		}
	}
	return nil
}

// mustRun runs a command and returns an error when it exits non-zero.
func mustRun(ctx context.Context, runner sys.Runner, name string, args ...string) error {
	res, err := runner.Run(ctx, sys.Cmd{Name: name, Args: args})
	if err == nil && res.ExitCode != 0 {
		err = fmt.Errorf("exit status %d: %s", res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}
	if err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

// syncLoop polls peers.d and applies changes with `wg syncconf`.
func syncLoop(ctx context.Context, cfg config, runner sys.Runner, clk sys.Clock) error {
	b, err := os.ReadFile(filepath.Join(cfg.KeyDir, "private.key"))
	if err != nil {
		return err
	}
	raw, err := decodeKey(b)
	if err != nil {
		return fmt.Errorf("private.key: %w", err)
	}
	privKey := base64.StdEncoding.EncodeToString(raw)
	lastKey := ""
	lastTmp := ""
	// lastPeerByFile keeps the last successfully parsed peer per file so a
	// file that fails to parse keeps its previous peer (guide §4.3).
	lastPeerByFile := map[string]peer{}
	ticker := clk.NewTicker(cfg.Poll)
	defer ticker.Stop()
	for {
		peers, bad, err := readPeersDir(cfg.PeersDir)
		if err != nil {
			log.Printf("scagent-wg: reading peers dir: %v", err)
		} else {
			for name, perr := range bad {
				log.Printf("scagent-wg: skipping %s: %v", name, perr)
			}
			// Build the desired set: valid peers plus the last-known peer
			// of each file that failed to parse (a half-written file must
			// never drop a working peer). Two peers claiming the same
			// AllowedIPs /32: the later file (by name) is rejected with a
			// warning.
			desired := make([]peer, 0, len(peers)+len(bad))
			seen := map[string]bool{}
			claimedIPs := map[string]string{} // allowed-ip -> peer key
			for _, name := range slices.Sorted(maps.Keys(peers)) {
				p := peers[name]
				overlap := false
				for _, ip := range p.AllowedIPs {
					if owner, ok := claimedIPs[ip.String()]; ok && owner != p.key() {
						log.Printf("scagent-wg: rejecting %s: AllowedIPs %s overlaps %s", name, ip, owner)
						overlap = true
						break
					}
				}
				if overlap {
					continue
				}
				desired = append(desired, p)
				seen[p.key()] = true
				lastPeerByFile[name] = p
				for _, ip := range p.AllowedIPs {
					claimedIPs[ip.String()] = p.key()
				}
			}
			for name, p := range lastPeerByFile {
				if _, isBad := bad[name]; isBad && !seen[p.key()] {
					desired = append(desired, p)
				}
			}
			// Drop last-known peers whose file was removed.
			for name := range lastPeerByFile {
				if _, stillThere := peers[name]; !stillThere {
					if _, isBad := bad[name]; !isBad {
						delete(lastPeerByFile, name)
					}
				}
			}
			key := peerSetKey(desired)
			if key != lastKey {
				tmp, err := applySyncConf(ctx, runner, cfg, privKey, desired, lastTmp)
				if err != nil {
					log.Printf("scagent-wg: wg syncconf: %v", err)
				} else {
					lastKey = key
					lastTmp = tmp
				}
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C():
		}
	}
}

// applySyncConf renders the full config and runs `wg syncconf <if> <tmp>`.
// It removes the previous tmp file (prevTmp) and returns the new tmp file
// path; the caller removes it on the next sync.
func applySyncConf(ctx context.Context, runner sys.Runner, cfg config, privKey string, peers []peer, prevTmp string) (string, error) {
	if prevTmp != "" {
		os.Remove(prevTmp)
	}
	rendered := renderSyncConf(privKey, cfg.ListenPort, peers)
	tmp, err := os.CreateTemp("", "scagent-wg-*.conf")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return "", err
	}
	if _, err := tmp.WriteString(rendered); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := mustRun(ctx, runner, "wg", "syncconf", cfg.Interface, tmpName); err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	return tmpName, nil
}
