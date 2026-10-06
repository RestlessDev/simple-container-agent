// SPDX-License-Identifier: Apache-2.0

// Package register implements first-boot registration with a setup
// code, persistence of the resulting identity, and clone detection
// (guide §5). Heartbeat and config pull live in this package too.
package register

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/cpclient"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/internal/identity"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/version"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// ConfigApplier applies a signed fleet-config bundle (task 37). The
// register flow applies the bundle from the registration response
// before any port opens.
type ConfigApplier interface {
	Apply(ctx context.Context, bundleJSON []byte, source string) (applied int64, changed bool, err error)
}

// KeyLoader reloads the CP key set and TLS pins from the identity
// store; the register flow calls it after the identity is persisted
// and before the fleet config is applied (the KeySet is empty until
// then).
type KeyLoader interface {
	LoadCPKeys(ctx context.Context) error
}

// FactsSource gathers the informational host facts of a registration.
type FactsSource interface {
	Facts(ctx context.Context) (apitypes.HostFacts, error)
}

// Registrar performs the registration flow (guide §5.3-§5.5).
type Registrar struct {
	HTTP    *http.Client
	Keys    *identity.Identity
	Store   *IdentityStore
	Applier ConfigApplier
	// LoadKeys reloads the CP key set and TLS pins from the identity
	// store after the identity is persisted (the KeySet is empty until
	// then); nil skips the reload.
	LoadKeys KeyLoader
	// PostApply runs after the fleet config is applied (the register
	// flow brings the tunnel up here); nil skips it.
	PostApply func(ctx context.Context) error
	Clock     sys.Clock
	Rnd       io.Reader
	Facts     FactsSource
	Host      identity.IDSource
	Log       *slog.Logger
	FS        FS
}

// Result is the outcome of a successful registration.
type Result struct {
	AgentID            string
	HeartbeatIntervalS int
	WebhookURL         string
	Tunnel             apitypes.RegisterTunnel
}

// ErrAlreadyRegistered is returned when the agent is already registered.
var ErrAlreadyRegistered = errors.New("register: already registered")

// ErrSetupCodeNeeded is returned on 401: the token was unknown, expired
// or already used, so a new setup code is required.
var ErrSetupCodeNeeded = errors.New("register: the setup code was rejected (unknown, expired or already used); obtain a new setup code")

// ErrNoRetry is the base of non-retryable registration failures.
type ErrNoRetry struct{ Msg string }

func (e *ErrNoRetry) Error() string { return e.Msg }

var agentIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Register runs the registration flow. It returns ErrAlreadyRegistered
// when the identity is already stored, ErrSetupCodeNeeded on 401, and
// ErrNoRetry for 400/409/422 (the CP's error code is surfaced).
func (r *Registrar) Register(ctx context.Context, in Input) (Result, error) {
	if _, ok, err := r.Store.Get(ctx); err != nil {
		return Result{}, err
	} else if ok {
		return Result{}, ErrAlreadyRegistered
	}
	if !in.DevMode && !strings.HasPrefix(in.CPURL, "https://") {
		return Result{}, errors.New("register: CP URL must be https (use --allow-insecure-cp only for development)")
	}
	hostIDs, err := r.Host.Read()
	if err != nil {
		return Result{}, fmt.Errorf("register: read host ids: %w", err)
	}
	facts, err := r.Facts.Facts(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("register: gather facts: %w", err)
	}
	req := r.buildRequest(in, hostIDs, facts)
	body, err := json.Marshal(req)
	if err != nil {
		return Result{}, err
	}
	resp, err := r.postWithRetry(ctx, in, body)
	if err != nil {
		return Result{}, err
	}
	if err := r.validateResponse(resp); err != nil {
		return Result{}, err
	}
	// Persist identity before anything else; a later failure leaves the
	// agent registered and `scagent run` retries bring-up on the next
	// start.
	rec := state.Identity{
		AgentID:         resp.AgentID,
		CPURL:           in.CPURL,
		CPKeys:          toStateKeys(resp.CP.Keys),
		TLSClientSPKI:   resp.CP.TLSClientSPKI,
		TunnelIP:        resp.Tunnel.IP,
		OverlayCIDR:     resp.Tunnel.OverlayCIDR,
		TunnelMode:      resp.Tunnel.Mode,
		MachineID:       hostIDs.MachineID,
		CloudInstanceID: hostIDs.InstanceID,
		RegisteredAt:    r.Clock.Now().UTC(),
	}
	if err := r.Store.Set(ctx, rec); err != nil {
		return Result{}, err
	}
	// Load the CP keys into the KeySet before the fleet config is
	// applied (the KeySet is empty until now).
	if r.LoadKeys != nil {
		if err := r.LoadKeys.LoadCPKeys(ctx); err != nil {
			return Result{}, fmt.Errorf("register: load cp keys: %w", err)
		}
	}
	// Apply the fleet config before any port opens.
	if r.Applier != nil && resp.FleetConfig.Generation > 0 {
		raw, err := json.Marshal(resp.FleetConfig)
		if err != nil {
			return Result{}, err
		}
		if _, _, err := r.Applier.Apply(ctx, raw, "register"); err != nil {
			return Result{}, fmt.Errorf("register: apply fleet config: %w", err)
		}
	}
	// Bring the tunnel up (address, MTU, link state) now that the
	// fleet config has set the WireGuard peers.
	if r.PostApply != nil {
		if err := r.PostApply(ctx); err != nil {
			return Result{}, fmt.Errorf("register: bring tunnel up: %w", err)
		}
	}
	if err := DeleteSetupCodeFile(r.FS); err != nil {
		r.Log.Warn("register: delete setup code file", "err", err)
	}
	return Result{
		AgentID:            resp.AgentID,
		HeartbeatIntervalS: resp.HeartbeatIntervalS,
		WebhookURL:         resp.WebhookURL,
		Tunnel:             resp.Tunnel,
	}, nil
}

// buildRequest assembles the guide §5.3 body.
func (r *Registrar) buildRequest(in Input, hostIDs identity.HostIDs, facts apitypes.HostFacts) apitypes.RegisterRequest {
	labels := map[string]string{}
	for k, v := range in.Labels {
		labels[k] = v
	}
	return apitypes.RegisterRequest{
		Token: in.Token.Reveal(),
		Agent: apitypes.RegisterAgent{
			Version:         version.Version,
			APIVersions:     []string{"v1"},
			MachineID:       hostIDs.MachineID,
			CloudInstanceID: hostIDs.InstanceID,
		},
		PublicKeys: apitypes.PublicKeys{
			Sign:    base64.RawURLEncoding.EncodeToString(r.Keys.SignPub),
			Enc:     base64.RawURLEncoding.EncodeToString(r.Keys.EncPub),
			WG:      base64.RawURLEncoding.EncodeToString(r.Keys.WGPub[:]),
			TLSSPKI: r.Keys.CertPin,
		},
		Labels: labels,
		Facts:  facts,
	}
}

// postWithRetry POSTs the registration body, retrying network errors
// and 5xx with backoff (1 s doubling to 60 s, at most 5 attempts).
// 400/401/409/422 are not retried.
func (r *Registrar) postWithRetry(ctx context.Context, in Input, body []byte) (*apitypes.RegisterResponse, error) {
	u := strings.TrimSuffix(in.CPURL, "/") + "/api/agents/register"
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		if attempt > 0 {
			delay := time.Second << min(attempt-1, 6)
			if delay > 60*time.Second {
				delay = 60 * time.Second
			}
			select {
			case <-r.Clock.After(delay):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := r.HTTP.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusOK:
			var out apitypes.RegisterResponse
			if err := json.Unmarshal(respBody, &out); err != nil {
				return nil, fmt.Errorf("register: malformed 200 body: %w", err)
			}
			return &out, nil
		case resp.StatusCode == http.StatusUnauthorized:
			return nil, ErrSetupCodeNeeded
		case resp.StatusCode == http.StatusBadRequest:
			return nil, &ErrNoRetry{Msg: "register: CP rejected the request as malformed (400); this is an agent bug, not retried"}
		case resp.StatusCode == http.StatusConflict:
			return nil, &ErrNoRetry{Msg: "register: this VM is already registered (409); not retried"}
		case resp.StatusCode == http.StatusUnprocessableEntity:
			return nil, &ErrNoRetry{Msg: fmt.Sprintf("register: CP rejected the facts (422): %s", cpError(respBody))}
		case resp.StatusCode >= 500:
			lastErr = fmt.Errorf("register: CP returned %d", resp.StatusCode)
			continue
		default:
			return nil, &ErrNoRetry{Msg: fmt.Sprintf("register: unexpected CP status %d", resp.StatusCode)}
		}
	}
	return nil, fmt.Errorf("register: giving up after 5 attempts: %w", lastErr)
}

// cpError extracts the CP's error.code/details from an error body.
func cpError(body []byte) string {
	var e struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &e); err != nil || e.Error.Code == "" {
		return strings.TrimSpace(string(body))
	}
	return e.Error.Code + ": " + e.Error.Message
}

// validateResponse checks the guide §5.3 response invariants.
func (r *Registrar) validateResponse(resp *apitypes.RegisterResponse) error {
	if !agentIDPattern.MatchString(resp.AgentID) {
		return &ErrNoRetry{Msg: "register: CP returned an invalid agent_id"}
	}
	switch resp.Tunnel.Mode {
	case "wireguard", "direct":
	default:
		return &ErrNoRetry{Msg: fmt.Sprintf("register: CP returned unknown tunnel mode %q", resp.Tunnel.Mode)}
	}
	if resp.Tunnel.IP != "" {
		ip := net.ParseIP(resp.Tunnel.IP)
		if ip == nil {
			return &ErrNoRetry{Msg: "register: CP returned an invalid tunnel ip"}
		}
		_, overlay, err := net.ParseCIDR(resp.Tunnel.OverlayCIDR)
		if err != nil || !overlay.Contains(ip) {
			return &ErrNoRetry{Msg: "register: CP returned a tunnel ip outside the overlay cidr"}
		}
	}
	return nil
}

// toStateKeys converts the wire CP keys to the state form.
func toStateKeys(keys []apitypes.CPKey) []state.CPKey {
	out := make([]state.CPKey, 0, len(keys))
	for _, k := range keys {
		out = append(out, state.CPKey{ID: k.ID, Ed25519: k.Ed25519, Role: k.Role})
	}
	return out
}

// CheckCPURL validates the CP base URL (https, or http in dev mode).
func CheckCPURL(raw string, dev bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" && !(dev && u.Scheme == "http") {
		return nil, errors.New("register: CP URL must be https")
	}
	if u.Host == "" {
		return nil, errors.New("register: CP URL has no host")
	}
	return u, nil
}

// NewHTTPClient builds the registration HTTP client: system roots plus
// the optional pin.
func NewHTTPClient(pin string) *http.Client {
	return cpclient.NewHTTPClient(pin)
}

// Signer signs agent→CP requests (webhooks, heartbeat, config pull)
// with the agent identity key (X-SCA-Key-Id = agent_id).
type Signer struct {
	Priv ed25519.PrivateKey
	ID   string
	Clk  sys.Clock
	Rnd  io.Reader
}

// Sign signs req with the agent key and sets the X-SCA-* headers.
func (s *Signer) Sign(req *http.Request, body []byte) error {
	nonce, err := sign.NewNonce(s.Rnd)
	if err != nil {
		return err
	}
	sign.Sign(s.Priv, s.ID, req, body, s.Clk.Now(), nonce)
	return nil
}
