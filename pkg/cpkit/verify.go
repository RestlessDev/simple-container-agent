// SPDX-License-Identifier: Apache-2.0

package cpkit

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// AgentVerifier verifies an agent-signed request (guide §7.2–§7.4). The
// X-SCA-Key-Id header carries the agent_id; the signing key is the
// agent's registered public_keys.sign, looked up by that id.
type AgentVerifier interface {
	// VerifyAgentRequest validates r and returns the agent_id that signed
	// it. body must be the exact request body bytes (empty for GET).
	VerifyAgentRequest(r *http.Request, body []byte) (agentID string, err error)
}

// NewAgentVerifier returns an AgentVerifier that looks up each agent's
// signing key via lookup. nonces is the shared replay cache; clk supplies
// the current time (pass time.Now in production). The timestamp window is
// ±60 s and the nonce TTL ~150 s, as in guide §7.4.
func NewAgentVerifier(lookup func(agentID string) (ed25519.PublicKey, bool), nonces *NonceCache, clk func() time.Time) AgentVerifier {
	return &agentVerifier{lookup: lookup, nonces: nonces, clk: clk}
}

type agentVerifier struct {
	lookup func(agentID string) (ed25519.PublicKey, bool)
	nonces *NonceCache
	clk    func() time.Time
}

var noncePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

// verifyErr classifies a verification failure so the HTTP layer can map it
// to a 401 with details.reason in {signature, stale, replayed}.
type verifyErr struct {
	reason string // "signature" | "stale" | "replayed"
	msg    string
}

func (e *verifyErr) Error() string { return e.msg }

// VerifyAgentRequest implements AgentVerifier. Order of checks: headers
// present → agent id known → timestamp window → nonce format → signature
// → nonce recorded. An unknown agent id is indistinguishable from a bad
// signature (both map to reason "signature").
func (v *agentVerifier) VerifyAgentRequest(r *http.Request, body []byte) (string, error) {
	agentID := r.Header.Get("X-SCA-Key-Id")
	tsStr := r.Header.Get("X-SCA-Timestamp")
	nonce := r.Header.Get("X-SCA-Nonce")
	sigStr := r.Header.Get("X-SCA-Signature")
	if agentID == "" || tsStr == "" || nonce == "" || sigStr == "" {
		return "", &verifyErr{reason: "signature", msg: "cpkit: missing X-SCA-* headers"}
	}

	pub, ok := v.lookup(agentID)
	if !ok {
		return "", &verifyErr{reason: "signature", msg: fmt.Sprintf("cpkit: unknown agent %q", agentID)}
	}

	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return "", &verifyErr{reason: "signature", msg: "cpkit: malformed timestamp"}
	}
	now := v.clk().Unix()
	window := int64(sign.DefaultWindow / time.Second)
	if diff := now - ts; diff > window || diff < -window {
		return "", &verifyErr{reason: "stale", msg: "cpkit: timestamp outside the accepted window"}
	}

	if !noncePattern.MatchString(nonce) {
		return "", &verifyErr{reason: "signature", msg: "cpkit: malformed nonce"}
	}

	sig, err := base64.RawURLEncoding.DecodeString(sigStr)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return "", &verifyErr{reason: "signature", msg: "cpkit: malformed signature"}
	}

	canon := sign.CanonicalRequest(r.Method, r.URL.EscapedPath(), r.URL.RawQuery, ts, nonce, body)
	if !ed25519.Verify(pub, canon, sig) {
		return "", &verifyErr{reason: "signature", msg: "cpkit: bad signature"}
	}

	if v.nonces != nil && v.nonces.Seen(agentID, nonce) {
		return "", &verifyErr{reason: "replayed", msg: "cpkit: replayed nonce"}
	}
	return agentID, nil
}

// VerifyWebhook verifies an agent webhook POST (guide §15.3): the request
// is signed exactly like any other agent request, and the body is a batch
// {"agent_id","events":[...]}. The agent_id in the body must equal the key
// id. It returns the agent id and the decoded events.
func VerifyWebhook(r *http.Request, body []byte, lookup func(agentID string) (ed25519.PublicKey, bool), nonces *NonceCache, now time.Time) (string, []apitypes.Event, error) {
	v := &agentVerifier{lookup: lookup, nonces: nonces, clk: func() time.Time { return now }}
	agentID, err := v.VerifyAgentRequest(r, body)
	if err != nil {
		return "", nil, err
	}
	var batch apitypes.EventBatch
	if err := json.Unmarshal(body, &batch); err != nil {
		return "", nil, &verifyErr{reason: "signature", msg: "cpkit: webhook body is not a valid event batch"}
	}
	if batch.AgentID != agentID {
		return "", nil, &verifyErr{reason: "signature", msg: "cpkit: webhook agent_id does not match key id"}
	}
	return agentID, batch.Events, nil
}

// SeqDeduper deduplicates webhook events by (agent_id, seq) (guide §15.3).
// It is the CP's job to drop already-seen events; this is the small helper
// the fake control plane uses.
type SeqDeduper struct {
	seen map[string]int64 // agentID -> highest seq seen
}

// NewSeqDeduper returns an empty SeqDeduper.
func NewSeqDeduper() *SeqDeduper {
	return &SeqDeduper{seen: make(map[string]int64)}
}

// Seen reports whether seq for agentID has already been delivered, and
// records it if not. Events are delivered in order, so only the highest
// seq per agent needs remembering.
func (d *SeqDeduper) Seen(agentID string, seq int64) bool {
	last, ok := d.seen[agentID]
	if ok && seq <= last {
		return true
	}
	d.seen[agentID] = seq
	return false
}

// IsVerifyError reports whether err is a verification failure and returns
// its coarse reason ("signature", "stale" or "replayed").
func IsVerifyError(err error) (reason string, ok bool) {
	var ve *verifyErr
	if errors.As(err, &ve) {
		return ve.reason, true
	}
	return "", false
}
