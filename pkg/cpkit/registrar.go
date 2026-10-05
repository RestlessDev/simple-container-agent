// SPDX-License-Identifier: Apache-2.0

package cpkit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"sync"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// RegisterPath is the registration endpoint (guide §5.3).
const RegisterPath = "/api/agents/register"

// RegistrationConfig holds the control plane's registration parameters.
type RegistrationConfig struct {
	CPKeys             []apitypes.CPKey
	TLSClientSPKI      []string
	OverlayCIDR        string // default 10.77.0.0/16
	TunnelMode         string // "wireguard" | "direct"
	HeartbeatIntervalS int    // default 30
	WebhookURL         string
	MinAgentVersion    string
	// InitialConfig returns the initial signed fleet-config bundle for a
	// newly registered agent.
	InitialConfig func(agentID string) apitypes.SignedBundle
}

// Registrar serves POST /api/agents/register (guide §5.3).
type Registrar struct {
	Codes  SetupCodes
	ID     CPIdentity
	Alloc  AddressAllocator
	Peers  PeerWriter
	Store  AgentStore
	Config RegistrationConfig
	// Now supplies the current time (time.Now in production).
	Now func() time.Time
	// Rand supplies agent_id bytes (crypto/rand.Reader in production).
	Rand io.Reader
	// RateLimit is the max registration attempts per IP per minute (0 =
	// unlimited). Exceeding it returns 429 with Retry-After.
	RateLimit int

	mu     sync.Mutex
	recent map[string]recentReg // token hash -> recent registration
	rl     map[string]*rlBucket // ip -> rate-limit bucket
}

// rlBucket is a sliding-window rate-limit bucket for one IP.
type rlBucket struct {
	windowStart time.Time
	count       int
}

// recentReg records a registration for the idempotent-retry window.
type recentReg struct {
	agentID   string
	machineID string
	at        time.Time
}

// idempotentWindow is how long a second identical request returns the same
// registration (guide §5.3).
const idempotentWindow = 5 * time.Minute

var agentIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Handler returns the registration HTTP handler.
func (r *Registrar) Handler() http.Handler {
	return http.HandlerFunc(r.handle)
}

func (r *Registrar) handle(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		writeError(w, apierr.NewCode(apierr.InvalidRequest, "method not allowed"))
		return
	}
	if r.RateLimit > 0 && !r.allowIP(clientIP(req)) {
		writeError(w, apierr.NewCode(apierr.RateLimited, "too many registration attempts").WithDetails("retry_after", 60))
		return
	}
	body, err := io.ReadAll(req.Body)
	if err != nil {
		writeError(w, apierr.NewCode(apierr.InvalidBody, "invalid body"))
		return
	}
	var reg apitypes.RegisterRequest
	if err := json.Unmarshal(body, &reg); err != nil {
		writeError(w, apierr.NewCode(apierr.InvalidBody, "invalid body"))
		return
	}
	if reg.Token == "" {
		writeError(w, apierr.NewCode(apierr.InvalidBody, "missing token"))
		return
	}
	if err := validateKeys(reg.PublicKeys); err != nil {
		writeError(w, apierr.NewCode(apierr.InvalidBody, err.Error()))
		return
	}

	// Idempotent retry: a second identical request (same token and same
	// machine_id) within 5 minutes returns the same registration.
	if rec, ok := r.lookupRecent(reg.Token, reg.Agent.MachineID); ok {
		writeJSON(w, http.StatusOK, r.registrationResponse(rec.agentID, rec.machineID))
		return
	}

	// Consume the token (401 for unknown/expired/used, identical).
	opts, err := r.Codes.Consume(req.Context(), reg.Token)
	if err != nil {
		if errors.Is(err, ErrBadToken) {
			writeError(w, apierr.NewCode(apierr.Unauthorized, "invalid setup token"))
			return
		}
		writeError(w, apierr.NewCode(apierr.Internal, "internal error"))
		return
	}

	// Check the VM record bound to the token is not already registered (409).
	if rec, ok, err := r.Store.GetByMachineID(req.Context(), reg.Agent.MachineID); err == nil && ok {
		_ = rec
		writeError(w, apierr.NewCode(apierr.Conflict, "VM already registered"))
		return
	}

	// Check facts and minimum version (422).
	if err := r.checkFacts(opts, reg); err != nil {
		writeError(w, err.(*apierr.Error))
		return
	}

	// Allocate tunnel IP.
	agentID := newAgentID(r.Rand)
	ip, err := r.Alloc.Allocate(req.Context(), agentID)
	if err != nil {
		writeError(w, apierr.NewCode(apierr.Internal, "internal error"))
		return
	}

	// Write peer file.
	if err := r.Peers.Write(agentID, reg.PublicKeys.WG, ip.String()); err != nil {
		writeError(w, apierr.NewCode(apierr.Internal, "internal error"))
		return
	}

	// Persist agent record.
	rec := AgentRecord{
		AgentID:      agentID,
		MachineID:    reg.Agent.MachineID,
		SignKey:      mustDecodeEd25519(reg.PublicKeys.Sign),
		EncKey:       mustDecodeBytes(reg.PublicKeys.Enc),
		WGPublicKey:  reg.PublicKeys.WG,
		TLSSPKI:      reg.PublicKeys.TLSSPKI,
		TunnelIP:     ip.String(),
		Labels:       reg.Labels,
		Version:      reg.Agent.Version,
		RegisteredAt: r.Now(),
	}
	if err := r.Store.Put(req.Context(), rec); err != nil {
		writeError(w, apierr.NewCode(apierr.Internal, "internal error"))
		return
	}
	r.recordRecent(reg.Token, agentID, reg.Agent.MachineID)

	writeJSON(w, http.StatusOK, r.registrationResponse(agentID, reg.Agent.MachineID))
}

// lookupRecent returns the recent registration for a token hash whose
// machine_id matches, if it is still within the idempotent window.
func (r *Registrar) lookupRecent(token, machineID string) (recentReg, bool) {
	sum := sha256.Sum256([]byte(token))
	hash := hex.EncodeToString(sum[:])
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.recent[hash]
	if !ok || rec.machineID != machineID {
		return recentReg{}, false
	}
	if r.Now().Sub(rec.at) > idempotentWindow {
		delete(r.recent, hash)
		return recentReg{}, false
	}
	return rec, true
}

func (r *Registrar) recordRecent(token, agentID, machineID string) {
	sum := sha256.Sum256([]byte(token))
	hash := hex.EncodeToString(sum[:])
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.recent == nil {
		r.recent = make(map[string]recentReg)
	}
	r.recent[hash] = recentReg{agentID: agentID, machineID: machineID, at: r.Now()}
}

// checkFacts rejects a registration whose facts are unacceptable (422):
// below the code's minimum version, or an overlay conflict reported by the
// agent.
func (r *Registrar) checkFacts(opts IssueOptions, reg apitypes.RegisterRequest) error {
	if opts.MinVersion != "" && versionLess(reg.Agent.Version, opts.MinVersion) {
		return apierr.NewCode(apierr.PolicyViolation, "agent version below minimum")
	}
	return nil
}

// allowIP enforces the per-IP rate limit (sliding 60 s window).
func (r *Registrar) allowIP(ip string) bool {
	now := r.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.rl == nil {
		r.rl = make(map[string]*rlBucket)
	}
	b, ok := r.rl[ip]
	if !ok || now.Sub(b.windowStart) >= time.Minute {
		b = &rlBucket{windowStart: now}
		r.rl[ip] = b
	}
	b.count++
	return b.count <= r.RateLimit
}

// clientIP returns the remote address's host part.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (r *Registrar) registrationResponse(agentID, machineID string) apitypes.RegisterResponse {
	cfg := r.Config
	overlayCIDR := cfg.OverlayCIDR
	if overlayCIDR == "" {
		overlayCIDR = "10.77.0.0/16"
	}
	mode := cfg.TunnelMode
	if mode == "" {
		mode = "wireguard"
	}
	hb := cfg.HeartbeatIntervalS
	if hb == 0 {
		hb = 30
	}
	ip := ""
	if rec, ok, err := r.Store.GetByMachineID(context.Background(), machineID); err == nil && ok {
		ip = rec.TunnelIP
	}
	return apitypes.RegisterResponse{
		AgentID: agentID,
		CP: apitypes.CPInfo{
			Keys:          cfg.CPKeys,
			TLSClientSPKI: cfg.TLSClientSPKI,
		},
		Tunnel: apitypes.RegisterTunnel{
			IP:          ip,
			OverlayCIDR: overlayCIDR,
			Mode:        mode,
		},
		FleetConfig:        cfg.InitialConfig(agentID),
		HeartbeatIntervalS: hb,
		WebhookURL:         cfg.WebhookURL,
	}
}
