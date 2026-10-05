// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
	"github.com/RestlessDev/simple-container-agent/pkg/cpkit"
)

// webhookHandler serves POST /api/agents/webhook: the agent delivers a
// batch of events to the CP (guide §15.3). The request is verified with
// the agent's signing key.
func (s *server) webhookHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		body := readAll(r)
		agentID, events, err := cpkit.VerifyWebhook(r, body,
			func(agentID string) (ed25519.PublicKey, bool) {
				rec, ok, _ := s.store.Get(context.Background(), agentID)
				if !ok {
					return nil, false
				}
				return rec.SignKey, true
			},
			s.nonce, time.Now())
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "webhook verification failed")
			return
		}
		s.muEvents.Lock()
		s.events[agentID] = append(s.events[agentID], events...)
		s.muEvents.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
}

// deliverWebhook signs and POSTs a batch of events to the agent's webhook
// URL (guide §15.3). The agent's webhook URL is the one it registered.
func (s *server) deliverWebhook(agentID string, events []apitypes.Event) error {
	rec, ok, _ := s.store.Get(context.Background(), agentID)
	if !ok {
		return fmt.Errorf("unknown agent %s", agentID)
	}
	// The agent's webhook URL is stored in the record's labels (set at
	// registration from the agent's webhook_url field).
	url := rec.Labels["webhook_url"]
	if url == "" {
		return fmt.Errorf("agent %s has no webhook URL", agentID)
	}
	body, err := json.Marshal(apitypes.EventBatch{AgentID: agentID, Events: events})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	now := time.Now()
	nonce := randomNonce()
	canon := sign.CanonicalRequest("POST", req.URL.EscapedPath(), req.URL.RawQuery, now.Unix(), nonce, body)
	sig := ed25519.Sign(s.keys.signPriv, canon)
	req.Header.Set("X-SCA-Key-Id", s.keys.keyID)
	req.Header.Set("X-SCA-Timestamp", fmt.Sprintf("%d", now.Unix()))
	req.Header.Set("X-SCA-Nonce", nonce)
	req.Header.Set("X-SCA-Signature", base64.RawURLEncoding.EncodeToString(sig))
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned %d", resp.StatusCode)
	}
	return nil
}

// randomNonce returns a random 32-byte base64url nonce.
func randomNonce() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// readAll reads the request body.
func readAll(r *http.Request) []byte {
	defer r.Body.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r.Body)
	return buf.Bytes()
}
