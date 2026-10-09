// SPDX-License-Identifier: Apache-2.0

// Package testvectors generates the published, language-neutral test
// vectors in docs/spec/testvectors/ from the agent's own crypto code
// (guide §7.2, §8, §16.2, §17.1). `go run ./hack/testvectors` rewrites
// them; TestVectorsUpToDate fails when the checked-in files drift from
// what the code produces.
package testvectors

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/backup/archive"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/seal"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
	"github.com/RestlessDev/simple-container-agent/pkg/cpkit"
)

// counterReader is a deterministic byte stream (0x00, 0x01, … from a
// start value) standing in for randomness, so every vector is fixed.
type counterReader struct{ next byte }

func (c *counterReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = c.next
		c.next++
	}
	return len(p), nil
}

func seq(start byte, n int) []byte {
	b := make([]byte, n)
	_, _ = (&counterReader{next: start}).Read(b)
	return b
}

func b64(b []byte) string  { return base64.StdEncoding.EncodeToString(b) }
func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// Files returns every vector file name and its JSON content.
func Files() (map[string][]byte, error) {
	out := map[string][]byte{}
	for name, gen := range map[string]func() (any, error){
		"signing.json":      signing,
		"sealed.json":       sealed,
		"fleet_config.json": fleetConfig,
		"backup.json":       backupVectors,
		"setup_code.json":   setupCode,
	} {
		v, err := gen()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(v); err != nil {
			return nil, err
		}
		out[name] = buf.Bytes()
	}
	return out, nil
}

// ---- §7.2 request signing ----

func signing() (any, error) {
	seed := seq(0, 32)
	priv := ed25519.NewKeyFromSeed(seed)
	type req struct {
		Description string `json:"description"`
		Method      string `json:"method"`
		Path        string `json:"path"`
		Query       string `json:"query"`
		Body        string `json:"body"`
		Timestamp   int64  `json:"timestamp"`
		Nonce       string `json:"nonce"`
		Canonical   string `json:"canonical_string"`
		BodySHA256  string `json:"body_sha256"`
		Signature   string `json:"x_sca_signature"`
	}
	cases := []req{
		{Description: "guide §7.2 worked example", Method: "POST", Path: "/v1/deployments/app-7f3a9c/redeploy", Query: "service=web", Body: `{"pull":true}`, Timestamp: 1789946012, Nonce: "Zx3yQp0mF7aBn2cD9eG5hA"},
		{Description: "GET, no query, empty body", Method: "GET", Path: "/v1/agent/info", Timestamp: 1789946012, Nonce: "AAAAAAAAAAAAAAAAAAAAAA"},
		{Description: "query parameters sorted by key then value; spaces as +", Method: "GET", Path: "/v1/deployments", Query: "state=running&label=tier%3Dgold&label=env=prod%20eu", Timestamp: 1789946013, Nonce: "nonce-with_dash-0001"},
		{Description: "escaped path is signed as sent (%2F kept)", Method: "GET", Path: "/v1/hostnames/a%2Fb.example.com", Timestamp: 1789946014, Nonce: "Q1w2E3r4T5y6U7i8O9p0Aa"},
		{Description: "DELETE with query, empty body", Method: "DELETE", Path: "/v1/deployments/app-7f3a9c", Query: "purge_volumes=true&wait=true", Timestamp: 1789946015, Nonce: "deleteNonce0000000000x"},
	}
	for i := range cases {
		c := &cases[i]
		sum := sha256.Sum256([]byte(c.Body))
		c.BodySHA256 = hex.EncodeToString(sum[:])
		canon := sign.CanonicalRequest(c.Method, c.Path, c.Query, c.Timestamp, c.Nonce, []byte(c.Body))
		c.Canonical = string(canon)
		c.Signature = b64u(ed25519.Sign(priv, canon))
	}
	return map[string]any{
		"spec":                    "guide §7.2: canonical string = 7 lines joined by \\n (no trailing newline); X-SCA-Signature = base64url (no padding) Ed25519 signature",
		"ed25519_seed_hex":        hex.EncodeToString(seed),
		"ed25519_public_key_b64":  b64(priv.Public().(ed25519.PublicKey)),
		"key_id":                  "k1",
		"requests":                cases,
		"canonical_query_example": map[string]string{"raw": "b=2&a=3&a=1&c=x%20y", "canonical": sign.CanonicalQuery("b=2&a=3&a=1&c=x%20y")},
	}, nil
}

// ---- §8 sealed secrets ----

func sealed() (any, error) {
	pub, priv, err := seal.GenerateKeyPair(&counterReader{next: 0x40})
	if err != nil {
		return nil, err
	}
	type c struct {
		Description string               `json:"description"`
		AAD         string               `json:"aad"`
		Plaintext   string               `json:"plaintext"`
		Sealed      apitypes.SealedValue `json:"sealed"`
	}
	var cases []c
	for i, tc := range []struct{ desc, aad, pt string }{
		{"env_secret for deployment app-7f3a9c", "app-7f3a9c|env_secret", `{"DB_PASSWORD":"s3cr3t"}`},
		{"registry_auth for ghcr.io", "app-7f3a9c|registry_auth|ghcr.io", `{"username":"bot","password":"ghp_example"}`},
		{"backup target credentials", "agent|backup_target|b2-main", `{"access_key_id":"AKIAEXAMPLE","secret_access_key":"wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}`},
		{"restore key for new deployment app-7f3a9c-new", "app-7f3a9c-new|restore_key", `{"kid":"app-1","data_key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="}`},
	} {
		sv, err := seal.Seal(pub, []byte(tc.pt), []byte(tc.aad), &counterReader{next: byte(0x80 + 32*i)})
		if err != nil {
			return nil, err
		}
		back, err := seal.Open(priv, sv, []byte(tc.aad))
		if err != nil || string(back) != tc.pt {
			return nil, fmt.Errorf("round trip failed: %v", err)
		}
		cases = append(cases, c{tc.desc, tc.aad, tc.pt, sv})
	}
	return map[string]any{
		"spec":                      "guide §8.2: HPKE RFC 9180 base mode, DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / ChaCha20-Poly1305, info \"scagent-sealed-v1\"; enc and ct are base64url without padding. Ciphertexts are randomized: implementations must OPEN these with the private key (and may compare their own seal output only when they can fix the ephemeral key).",
		"recipient_private_key_b64": b64(priv),
		"recipient_public_key_b64":  b64(pub),
		"info":                      "scagent-sealed-v1",
		"cases":                     cases,
	}, nil
}

// ---- §17.1 fleet config signing ----

func fleetConfig() (any, error) {
	seed := seq(0x20, 32)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	fc := apitypes.FleetConfig{
		Generation:      42,
		IssuedAt:        time.Date(2026, 9, 20, 15, 0, 0, 0, time.UTC),
		CPKeys:          []apitypes.CPKey{{ID: "k1", Ed25519: b64(pub), Role: "admin"}},
		CPTLSClientSPKI: []string{"sha256:" + hex.EncodeToString(seq(0x70, 32))},
		DataPath:        "wireguard",
		Overlay:         apitypes.Overlay{CIDR: "10.77.0.0/16", ListenPort: 51820},
		CoreEndpoint:    "core.example.com:51820",
		ProxyGroups: map[string][]apitypes.ProxyEntry{
			"default": {{Name: "core-1", WGPublicKey: b64(seq(0x90, 32)), TunnelIP: "10.77.1.5", API: true}},
		},
		HeartbeatIntervalS: 30,
		WebhookURL:         "https://cp.example.com/api/agents/events",
		FeatureFlags:       map[string]bool{"exec": false},
	}
	raw, err := json.Marshal(fc)
	if err != nil {
		return nil, err
	}
	var bundle map[string]any
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return nil, err
	}
	signed, err := cpkit.SignFleetConfig(fc, "k1", priv)
	if err != nil {
		return nil, err
	}
	full, err := json.Marshal(signed)
	if err != nil {
		return nil, err
	}
	canon, err := apitypes.CanonicalJSON(full, "signature")
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(pub, canon, mustB64u(signed.Signature)) {
		return nil, fmt.Errorf("fleet signature does not verify over the canonical bytes")
	}
	var signedObj map[string]any
	_ = json.Unmarshal(full, &signedObj)
	return map[string]any{
		"spec":                   "guide §17.1: Ed25519 over the canonical JSON of the bundle exactly as sent (keys sorted at every level, no whitespace, UTF-8, arrays in order, null and empty fields kept as sent) with the \"signature\" field removed and \"signed_by\" present; signature base64url, no padding",
		"ed25519_seed_hex":       hex.EncodeToString(seed),
		"ed25519_public_key_b64": b64(pub),
		"signed_bundle":          signedObj,
		"canonical_json":         string(canon),
		"signature":              signed.Signature,
	}, nil
}

func mustB64u(s string) []byte {
	b, _ := base64.RawURLEncoding.DecodeString(s)
	return b
}

// ---- §16.2 backup format ----

type memSink struct{ parts map[string]*bytes.Buffer }

type nopCloser struct{ *bytes.Buffer }

func (nopCloser) Close() error { return nil }

func (m *memSink) NewPart(name string) (io.WriteCloser, error) {
	b := &bytes.Buffer{}
	m.parts[name] = b
	return nopCloser{b}, nil
}

func backupVectors() (any, error) {
	dk, err := archive.NewDataKey(&counterReader{next: 0})
	if err != nil {
		return nil, err
	}
	recipPub, recipPriv, err := seal.GenerateKeyPair(&counterReader{next: 0x60})
	if err != nil {
		return nil, err
	}
	var rp [32]byte
	copy(rp[:], recipPub)
	const depID, backupID = "app-7f3a9c", "2026-09-20T03-00-00Z"
	wrapped, err := archive.WrapDataKey(dk, archive.Recipient{KeyID: "app-1", Pub: rp}, depID, backupID, &counterReader{next: 0xa0})
	if err != nil {
		return nil, err
	}
	var priv32 [32]byte
	copy(priv32[:], recipPriv)
	if back, err := archive.UnwrapDataKey(wrapped, priv32, depID, backupID); err != nil || back != dk {
		return nil, fmt.Errorf("unwrap round trip failed: %v", err)
	}
	// A small spec stream: 3 chunks of 16 bytes (chunk size shrunk for
	// the vector; production uses 1 MiB), one part.
	plain := []byte(`{"compose":"services: {}","deployment_id":"app-7f3a9c"}`)
	sink := &memSink{parts: map[string]*bytes.Buffer{}}
	parts, _, err := archive.EncryptStream(dk, backupID, "spec", "spec.json.enc", bytes.NewReader(plain), sink, archive.Options{ChunkSize: 16, ChunksPerPart: 2})
	if err != nil {
		return nil, err
	}
	var partOut []map[string]any
	for _, p := range parts {
		partOut = append(partOut, map[string]any{"name": p.Name, "size": p.Size, "sha256": p.SHA256, "ciphertext_b64": b64(sink.parts[p.Name].Bytes())})
	}
	sk := archive.StreamKey(dk, "spec")
	m := apitypes.Manifest{
		V: 1, BackupID: backupID, DeploymentID: depID, AgentID: "agt_01HZXK3M9P", AgentVersion: "0.1.0",
		CreatedAt: time.Date(2026, 9, 20, 3, 0, 12, 0, time.UTC), Consistency: "stop",
		Cipher: "aes-256-gcm-chunked-v1", ChunkSize: 16, Compression: "zstd",
		Recipients: []apitypes.ManifestRecipient{{KID: "app-1", Enc: wrapped.Enc, CT: wrapped.CT}},
	}
	for _, p := range parts {
		m.Parts = append(m.Parts, apitypes.ManifestPart{Name: p.Name, Size: p.Size, SHA256: p.SHA256})
	}
	mac, err := archive.ComputeManifestMAC(&m, dk)
	if err != nil {
		return nil, err
	}
	m.MAC = mac
	return map[string]any{
		"spec":                      "guide §16.2: data key wrapped per recipient with HPKE (info \"scagent-backup-v1\", aad \"<deployment_id>|<backup_id>|data_key\"); streams AES-256-GCM with key HKDF-SHA256(data_key, salt empty, info \"scagent-part-v1|<stream>\"), nonce 4 zero bytes + 8-byte big-endian chunk index, AAD \"<backup_id>|<stream>|\" + 'M' or 'F' (final chunk); manifest MAC = HMAC-SHA256 keyed HKDF(data_key, info \"scagent-manifest-mac-v1\") over canonical JSON without mac and recipients, base64url",
		"deployment_id":             depID,
		"backup_id":                 backupID,
		"data_key_b64":              b64(dk[:]),
		"recipient_private_key_b64": b64(recipPriv),
		"recipient_public_key_b64":  b64(recipPub),
		"wrapped_data_key":          map[string]string{"kid": "app-1", "enc": wrapped.Enc, "ct": wrapped.CT},
		"stream":                    map[string]any{"stream": "spec", "stream_key_hex": hex.EncodeToString(sk[:]), "chunk_size": 16, "plaintext": string(plain), "parts": partOut},
		"manifest":                  m,
	}, nil
}

// ---- §5.1 setup codes ----

func setupCode() (any, error) {
	c := apitypes.SetupCode{
		URL:    "https://cp.example.com",
		Token:  b64u(seq(0x10, 32)),
		Pin:    "sha256:" + hex.EncodeToString(seq(0x50, 32)),
		Labels: map[string]string{"pool": "default", "region": "nyc3"},
	}
	code, err := apitypes.EncodeSetupCode(c)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"spec":       "guide §5.1: \"sca1.\" + base64url (no padding) of the JSON object {u,t,p?,l?,v?}",
		"fields":     c,
		"setup_code": code,
	}, nil
}
