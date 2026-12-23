// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/RestlessDev/simple-container-agent/pkg/client"
)

// global holds the shared global flags (--agent, --key-dir, --agent-pin).
// They are registered on the app's Global flag set and on each command's
// own flag set, so they work before or after the subcommand.
var global globalFlags

// globalFlags are the flags shared by every command that talks to an
// agent: --agent, --key-dir and --agent-pin.
type globalFlags struct {
	agent    string
	keyDir   string
	agentPin string
}

// addGlobalFlags registers the shared flags on a command's own flag set.
// They default to the values given before the subcommand, so both
// `scactl --agent URL info` and `scactl info --agent URL` work.
func addGlobalFlags(fs *flag.FlagSet, g *globalFlags) {
	fs.StringVar(&g.agent, "agent", global.agent, "agent base URL, e.g. https://10.77.0.7:8443")
	fs.StringVar(&g.keyDir, "key-dir", global.keyDir, "directory holding the client cert/key and sign key")
	fs.StringVar(&g.agentPin, "agent-pin", global.agentPin, "agent TLS SPKI pin (sha256:<hex>)")
}

// parseArgs parses flags that come before, between or after a command's
// positional arguments, which fs.Args returns. Everything after "--" is
// positional.
func parseArgs(fs *flag.FlagSet, args []string) error {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return err
		}
		rest := fs.Args()
		if n := len(args) - len(rest); len(rest) == 0 || n > 0 && args[n-1] == "--" {
			return fs.Parse(append(append([]string{"--"}, pos...), rest...))
		}
		pos, args = append(pos, rest[0]), rest[1:]
	}
}

// newClient builds a pkg/client.Client from the global flags. It loads
// the client cert/key and sign key from keyDir (produced by `scactl
// keygen`). The agent pin is optional; when absent the system roots are
// used.
func newClient(g *globalFlags) (*client.Client, error) {
	if g.agent == "" {
		return nil, errors.New("--agent is required")
	}
	o := client.Options{BaseURL: g.agent, AgentSPKIPin: g.agentPin}
	if g.keyDir != "" {
		// Load the client cert and sign key if present; a key-dir without
		// keys (e.g. a fresh temp dir in tests) falls back to no mTLS.
		if _, err := os.Stat(filepath.Join(g.keyDir, "client.crt")); err == nil {
			cert, err := loadClientCert(g.keyDir)
			if err != nil {
				return nil, err
			}
			o.ClientCert = cert
		}
		if _, err := os.Stat(filepath.Join(g.keyDir, "sign.key")); err == nil {
			signKey, keyID, err := loadSignKey(g.keyDir)
			if err != nil {
				return nil, err
			}
			o.SignKey = signKey
			o.KeyID = keyID
		}
	}
	return client.New(o)
}

// loadClientCert loads the mTLS client certificate and key from keyDir.
func loadClientCert(keyDir string) (tls.Certificate, error) {
	certPEM, err := os.ReadFile(filepath.Join(keyDir, "client.crt"))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("read client.crt: %w", err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(keyDir, "client.key"))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("read client.key: %w", err)
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}

// loadSignKey loads the Ed25519 signing key and its key id from keyDir.
func loadSignKey(keyDir string) (ed25519.PrivateKey, string, error) {
	keyPEM, err := os.ReadFile(filepath.Join(keyDir, "sign.key"))
	if err != nil {
		return nil, "", fmt.Errorf("read sign.key: %w", err)
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, "", errors.New("sign.key: not a PEM private key")
	}
	priv, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, "", fmt.Errorf("sign.key: parse: %w", err)
	}
	ed, ok := priv.(ed25519.PrivateKey)
	if !ok {
		return nil, "", errors.New("sign.key: not an Ed25519 key")
	}
	pub := ed.Public().(ed25519.PublicKey)
	// The key id the agent pinned this key under: the contents of an
	// optional "key-id" file in the key dir (e.g. "k1"), else the
	// base64url public key (the id `scactl keygen` prints).
	keyID := base64.RawURLEncoding.EncodeToString(pub)
	if raw, err := os.ReadFile(filepath.Join(keyDir, "key-id")); err == nil {
		if id := strings.TrimSpace(string(raw)); id != "" {
			keyID = id
		}
	}
	return ed, keyID, nil
}

// writeJSON writes v as indented JSON to w followed by a newline.
func writeJSON(w io.Writer, v any) error {
	b, err := jsonMarshalIndent(v)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, string(b))
	return err
}
