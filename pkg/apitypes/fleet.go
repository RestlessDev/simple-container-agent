// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"encoding/json"
	"errors"
	"time"
)

// FleetConfig is the fleet-config bundle payload (guide §17.1). It is
// signed; the signature lives in SignedBundle.
type FleetConfig struct {
	Generation         int64                   `json:"generation"`
	IssuedAt           time.Time               `json:"issued_at"`
	CPKeys             []CPKey                 `json:"cp_keys"`
	CPTLSClientSPKI    []string                `json:"cp_tls_client_spki"`
	DataPath           string                  `json:"data_path"`
	Overlay            Overlay                 `json:"overlay"`
	CoreEndpoint       string                  `json:"core_endpoint"`
	ProxyGroups        map[string][]ProxyEntry `json:"proxy_groups"`
	APISources         []APISource             `json:"api_sources"`
	HeartbeatIntervalS int                     `json:"heartbeat_interval_s"`
	MinAgentVersion    string                  `json:"min_agent_version"`
	WebhookURL         string                  `json:"webhook_url"`
	MetricsURL         *string                 `json:"metrics_url"` // explicit null
	BackupTargets      map[string]BackupTarget `json:"backup_targets"`
	FeatureFlags       map[string]bool         `json:"feature_flags"`
	// HostRestarts turns on planned host restarts; nil leaves them off
	// (guide §18.6).
	HostRestarts *HostRestartPolicy `json:"host_restarts,omitempty"`
}

// CPKey is one control-plane signing key (guide §5.3, §17.1).
type CPKey struct {
	ID      string `json:"id"`
	Ed25519 string `json:"ed25519"`
	Role    string `json:"role"` // admin|read-only
}

// Overlay is the WireGuard overlay settings (guide §17.1).
type Overlay struct {
	CIDR       string `json:"cidr"`
	ListenPort int    `json:"listen_port"`
}

// ProxyEntry is one entry of a proxy group (guide §17.1). It is a union:
// exactly one of the wireguard shape ({name, wg_public_key, tunnel_ip}),
// the {cidr} shape, or the {host} shape.
type ProxyEntry struct {
	Name        string `json:"name,omitempty"`
	WGPublicKey string `json:"wg_public_key,omitempty"`
	TunnelIP    string `json:"tunnel_ip,omitempty"`
	API         bool   `json:"api,omitempty"`
	CIDR        string `json:"cidr,omitempty"`
	Host        string `json:"host,omitempty"`
}

// Validate requires exactly one of the three shapes.
func (p ProxyEntry) Validate() error {
	wg := p.Name != "" && p.WGPublicKey != "" && p.TunnelIP != ""
	cidr := p.CIDR != ""
	host := p.Host != ""
	n := 0
	for _, ok := range []bool{wg, cidr, host} {
		if ok {
			n++
		}
	}
	if n != 1 {
		return errors.New("apitypes: proxy entry must be exactly one of {name,wg_public_key,tunnel_ip}, {cidr} or {host}")
	}
	return nil
}

// APISource is one API source (guide §17.1): a CIDR the firewall admits.
type APISource struct {
	CIDR string `json:"cidr"`
}

// SignedBundle is a signed fleet-config bundle (guide §17.1): the
// FleetConfig fields plus signed_by and signature. ParseSignedBundle keeps
// the raw bytes so a parsed bundle re-marshals byte-for-byte unchanged.
type SignedBundle struct {
	FleetConfig
	SignedBy  string          `json:"signed_by"`
	Signature string          `json:"signature"`
	Raw       json.RawMessage `json:"-"`
}

// ParseSignedBundle parses raw leniently (unknown keys are ignored, as
// clients must do) and keeps the raw bytes for re-emission and signing.
func ParseSignedBundle(raw []byte) (SignedBundle, error) {
	var b SignedBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return SignedBundle{}, err
	}
	b.Raw = append(json.RawMessage(nil), raw...)
	return b, nil
}

// SigningBytes returns the canonical JSON of the bundle with the signature
// field removed — the bytes the CP signs and agents verify (guide §17.1).
// A bundle built in memory (no Raw) marshals from its fields.
func (b SignedBundle) SigningBytes() ([]byte, error) {
	if len(b.Raw) > 0 {
		return CanonicalJSON(b.Raw, "signature")
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	return CanonicalJSON(raw, "signature")
}

// MarshalJSON re-emits the raw bytes of a parsed bundle unchanged; a
// bundle built in memory marshals from its fields.
func (b SignedBundle) MarshalJSON() ([]byte, error) {
	if len(b.Raw) > 0 {
		return b.Raw, nil
	}
	type alias SignedBundle
	return json.Marshal(alias(b))
}
