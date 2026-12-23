// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
	"github.com/RestlessDev/simple-container-agent/pkg/cpkit"
)

// cpKeys holds the control plane's own identity: its signing key and the
// TLS client certificate it presents to agents.
type cpKeys struct {
	signPriv ed25519.PrivateKey
	signPub  ed25519.PublicKey
	keyID    string
	cert     tls.Certificate
	spki     string
	// clientPub/clientID back the cp-client cert (guide §7.1 mTLS); the
	// agent trusts this public key for client-cert pinning.
	clientPub ed25519.PublicKey
	clientID  string
}

// loadOrCreateCPKeys loads the CP's signing key and client cert from dir,
// creating them if absent (idempotent).
func loadOrCreateCPKeys(dir string) (*cpKeys, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	signPath := filepath.Join(dir, "cp-sign.key")
	certPath := filepath.Join(dir, "cp-client.crt")
	keyPath := filepath.Join(dir, "cp-client.key")

	var signPriv ed25519.PrivateKey
	if b, err := os.ReadFile(signPath); err == nil {
		block, _ := pem.Decode(b)
		if block == nil {
			return nil, errors.New("cp-sign.key: not a PEM private key")
		}
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		var ok bool
		signPriv, ok = k.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("cp-sign.key: not an Ed25519 key")
		}
	} else {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		signPriv = priv
		der, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return nil, err
		}
		if err := writeFile0600(signPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err != nil {
			return nil, err
		}
		_ = pub
	}

	var cert tls.Certificate
	if _, err := os.Stat(certPath); err == nil {
		cert, err = tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, err
		}
	} else {
		// Self-signed client cert; agents pin the SPKI, not the chain.
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if err != nil {
			return nil, err
		}
		tmpl := &x509.Certificate{
			SerialNumber: serial,
			Subject:      pkix.Name{CommonName: "fakecp"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		certPub, certPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, certPub, certPriv)
		if err != nil {
			return nil, err
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(certPriv)
		if err != nil {
			return nil, err
		}
		if err := writeFile0600(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
			return nil, err
		}
		if err := writeFile0600(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})); err != nil {
			return nil, err
		}
		cert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: certPriv}
	}

	// SPKI pin of the client cert (guide §7.1).
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err != nil {
		return nil, err
	}
	sum := sha256Sum(spki)
	clientPub, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("cp-client.crt: not an Ed25519 key")
	}
	return &cpKeys{
		signPriv:  signPriv,
		signPub:   signPriv.Public().(ed25519.PublicKey),
		keyID:     base64.RawURLEncoding.EncodeToString(signPriv.Public().(ed25519.PublicKey)),
		cert:      cert,
		spki:      "sha256:" + base64.StdEncoding.EncodeToString(sum),
		clientPub: clientPub,
		clientID:  base64.RawURLEncoding.EncodeToString(clientPub),
	}, nil
}

// cpIdentity returns the CPIdentity handed to agents at registration. It
// includes both the signing key (guide §7.2 request signatures) and the
// client-cert public key (guide §7.1 mTLS pinning), so an agent accepts
// clients presenting cp-client.crt.
func (k *cpKeys) cpIdentity() cpkit.CPIdentity {
	return cpkit.CPIdentity{
		Keys: []apitypes.CPKey{
			{
				ID:      k.keyID,
				Ed25519: base64.StdEncoding.EncodeToString(k.signPub),
				Role:    "admin",
			},
			{
				ID:      k.clientID,
				Ed25519: base64.StdEncoding.EncodeToString(k.clientPub),
				Role:    "admin",
			},
		},
		TLSClientSPKI: []string{k.spki},
	}
}

// server is the running fake control plane.
type server struct {
	store *memStore
	keys  *cpKeys
	codes cpkit.SetupCodes
	reg   *cpkit.Registrar
	ver   cpkit.AgentVerifier
	nonce *cpkit.NonceCache
	// webhookURL is the agent-facing webhook endpoint (guide §15.3).
	webhookURL string
	// serverPin is the SPKI pin of the agent-facing server cert (the
	// identity the agent verifies over TLS; guide §7.1).
	serverPin string
	// dataPath is the tunnel mode in the issued fleet config: "direct"
	// (harness default, agent API reachable on the VM IP) or "wireguard".
	dataPath string
	// apiSources are CIDRs the agent's firewall admits for its API in
	// direct mode (guide §10.4); empty means no API-prefix rule.
	apiSources string
	// events records delivered webhook events per agent.
	events map[string][]apitypes.Event
	// muEvents guards events.
	muEvents sync.Mutex
	// proxyGroups is the current proxy-groups bundle pushed to agents.
	proxyGroups apitypes.SignedBundle
	// signer signs fleet-config bundles.
	signer *fleetSigner
	// publicURL is the agent-facing CP base URL embedded in issued setup
	// codes (empty leaves the code's u field unset).
	publicURL string
}

// fleetSigner signs fleet-config bundles with the CP's signing key.
type fleetSigner struct {
	keyID string
	priv  ed25519.PrivateKey
}

func (s *fleetSigner) sign(b apitypes.FleetConfig) (apitypes.SignedBundle, error) {
	return cpkit.SignFleetConfig(b, s.keyID, s.priv)
}

// newServer wires the fake control plane.
func newServer(store *memStore, keys *cpKeys, codes cpkit.SetupCodes, overlayCIDR string) *server {
	nonce := cpkit.NewNonceCache(time.Now, 5*time.Minute, 4096)
	ver := cpkit.NewAgentVerifier(
		func(agentID string) (ed25519.PublicKey, bool) {
			rec, ok, _ := store.Get(context.Background(), agentID)
			if !ok {
				return nil, false
			}
			return rec.SignKey, true
		},
		nonce, time.Now,
	)
	s := &server{
		store:  store,
		keys:   keys,
		codes:  codes,
		ver:    ver,
		nonce:  nonce,
		events: make(map[string][]apitypes.Event),
		signer: &fleetSigner{keyID: keys.keyID, priv: keys.signPriv},
	}
	alloc := newAllocStore()
	overlayCIDRPrefix, err := netip.ParsePrefix(overlayCIDR)
	if err != nil {
		overlayCIDRPrefix = netip.MustParsePrefix("10.77.0.0/16")
	}
	reg := &cpkit.Registrar{
		Codes: codes,
		ID:    keys.cpIdentity(),
		Alloc: cpkit.NewOverlayAllocator(overlayCIDRPrefix, nil, alloc),
		Peers: &noopPeerWriter{},
		Store: store,
		Config: cpkit.RegistrationConfig{
			CPKeys:             keys.cpIdentity().Keys,
			TLSClientSPKI:      keys.cpIdentity().TLSClientSPKI,
			OverlayCIDR:        overlayCIDR,
			TunnelMode:         "direct",
			HeartbeatIntervalS: 30,
			WebhookURL:         s.webhookURL,
			MinAgentVersion:    "",
			InitialConfig: func(agentID string) apitypes.SignedBundle {
				return s.initialConfig(agentID)
			},
		},
		Now:  time.Now,
		Rand: rand.Reader,
	}
	s.reg = reg
	return s
}

// initialConfig builds the initial signed fleet-config bundle for a new
// agent and persists it so the config endpoint can serve it.
func (s *server) initialConfig(agentID string) apitypes.SignedBundle {
	dataPath := s.dataPath
	if dataPath == "" {
		dataPath = "direct"
	}
	var apiSources []apitypes.APISource
	for _, cidr := range strings.Split(strings.TrimSpace(s.apiSources), ",") {
		if cidr = strings.TrimSpace(cidr); cidr != "" {
			apiSources = append(apiSources, apitypes.APISource{CIDR: cidr})
		}
	}
	b, err := s.signer.sign(apitypes.FleetConfig{
		Generation: 1,
		CPKeys:     s.keys.cpIdentity().Keys,
		DataPath:   dataPath,
		APISources: apiSources,
		Overlay:    apitypes.Overlay{CIDR: "10.77.0.0/16", ListenPort: 51820},
	})
	if err != nil {
		return apitypes.SignedBundle{}
	}
	s.store.setConfig(agentID, b)
	return b
}

// noopPeerWriter discards peer files (the fake CP has no WireGuard).
type noopPeerWriter struct{}

func (n *noopPeerWriter) Write(agentID, addr string, pub string) error { return nil }
func (n *noopPeerWriter) Remove(agentID string) error                  { return nil }

// serveCmd implements `fakecp serve --listen :8443 --data-dir DIR
// [--overlay-cidr 10.77.0.0/16]`.
func serveCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", ":8443", "listen address")
	dataDir := fs.String("data-dir", "./fakecp-data", "data directory")
	overlayCIDR := fs.String("overlay-cidr", "10.77.0.0/16", "overlay CIDR")
	adminListen := fs.String("admin-listen", "", "admin API address (http). When set, the admin API listens here instead of a second port; when empty, /admin/ shares the TLS listener")
	publicURL := fs.String("public-url", "", "agent-facing CP base URL embedded in issued setup codes")
	dataPath := fs.String("data-path", "direct", "tunnel mode in the issued fleet config: 'direct' (agent API reachable on the VM IP, harness default) or 'wireguard'")
	apiSources := fs.String("api-sources", "", "comma-separated CIDRs the agent firewall admits for its API in direct mode")
	allowPublic := fs.Bool("allow-public", false, "accepted for the harness; the admin API is intentionally unauthenticated (dev-only, binds to the admin listener)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	// allow-public is a no-op accepted for harness compatibility; the dev
	// admin API is unauthenticated by design (it only ever binds to the
	// admin listener, which the harness sets to 127.0.0.1).
	_ = *allowPublic
	keys, err := loadOrCreateCPKeys(filepath.Join(*dataDir, "keys"))
	if err != nil {
		fmt.Fprintf(stderr, "serve: keys: %v\n", err)
		return 1
	}
	store, err := openStore(filepath.Join(*dataDir, "agents.json"))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "serve: agents: %v\n", err)
		return 1
	}
	codes, err := newFileSetupCodes(filepath.Join(*dataDir, "codes.json"), time.Now)
	if err != nil {
		fmt.Fprintf(stderr, "serve: codes: %v\n", err)
		return 1
	}
	s := newServer(store, keys, codes, *overlayCIDR)
	s.webhookURL = webhookURL(*publicURL, *listen)
	s.publicURL = *publicURL
	s.dataPath = *dataPath
	s.apiSources = *apiSources
	if s.dataPath == "" {
		s.dataPath = "direct"
	}
	s.reg.Config.TunnelMode = s.dataPath

	mux := http.NewServeMux()
	mux.Handle(cpkit.RegisterPath, s.reg.Handler())
	// Legacy-free variable segment routing: the agent calls
	// /api/agents/{agent_id}/heartbeat and /api/agents/{agent_id}/config
	// (cpkit tests and the in-repo e2e fakecp use the same shape).
	mux.Handle("/api/agents/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			cpkit.HeartbeatHandler(store, s.latestGeneration, s.ver).ServeHTTP(w, r)
		case strings.HasSuffix(r.URL.Path, "/config"):
			cpkit.ConfigHandler(store, s.ver).ServeHTTP(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	mux.Handle("/api/agents/webhook", s.webhookHandler())

	// Self-signed server cert for the agent-facing HTTPS listener, valid
	// for the loopback and any configured public-IP set (the harness host
	// the agent reaches the CP at).
	var extraIPs []net.IP
	if s.publicURL != "" {
		if u, err := url.Parse(s.publicURL); err == nil && u.Hostname() != "" {
			if ip := net.ParseIP(u.Hostname()); ip != nil {
				extraIPs = append(extraIPs, ip)
			}
		}
	}
	if len(extraIPs) == 0 {
		// Harness default: the agent reaches the fake CP on the libvirt
		// gateway (192.168.122.1) when the public URL is unset.
		extraIPs = append(extraIPs, net.ParseIP("192.168.122.1"))
	}
	var serverCert tls.Certificate
	serverCert, s.serverPin, err = selfSignedServerCert(filepath.Join(*dataDir, "keys"), extraIPs)
	if err != nil {
		fmt.Fprintf(stderr, "serve: server cert: %v\n", err)
		return 1
	}
	hs := &http.Server{
		Addr:      *listen,
		Handler:   mux,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{serverCert}, MinVersion: tls.VersionTLS13},
	}

	// Admin API: on its own plain-HTTP listener when --admin-listen is set
	// (the harness binds it to 127.0.0.1), else attached to the main
	// listener under /admin/.
	if *adminListen != "" {
		admux := http.NewServeMux()
		admux.Handle("/admin/", s.adminHandler())
		admSrv := &http.Server{Addr: *adminListen, Handler: admux}
		go func() {
			if err := admSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				fmt.Fprintf(stderr, "serve: admin: %v\n", err)
			}
		}()
	} else {
		mux.Handle("/admin/", s.adminHandler())
	}

	log := slog.New(slog.NewTextHandler(stderr, nil))
	log.Info("fakecp listening", "addr", *listen, "overlay", *overlayCIDR, "admin-listen", *adminListen)
	if err := hs.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(stderr, "serve: %v\n", err)
		return 1
	}
	return 0
}

// latestGeneration returns the current config generation for an agent.
func (s *server) latestGeneration(_ context.Context, agentID string) int64 {
	b, ok, _ := s.store.Config(context.Background(), agentID)
	if !ok {
		return 0
	}
	return b.Generation
}

// webhookURL is where agents send events: the public URL when there is
// one, since a listen address is often not reachable from the agent.
func webhookURL(public, listen string) string {
	if public == "" {
		public = "https://" + hostPort(listen)
	}
	return strings.TrimRight(public, "/") + "/api/agents/webhook"
}

// hostPort returns the host:port of a listen address, defaulting the host
// to the machine's IP when the address is ":port".
func hostPort(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}
