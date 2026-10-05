// SPDX-License-Identifier: Apache-2.0

// Package helpers holds CP-side helpers built on pkg/client: sealing
// secrets to an agent, generating setup codes)Skip, and signing
// fleet-config bundles. They are re-exported by pkg/cpkit (task 40).
package helpers

import (
	"context"
	"encoding/base64"
	"io"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/seal"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
	"github.com/RestlessDev/simple-container-agent/pkg/client"
)

func decodeBase64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}

// SealValue encrypts plaintext to the agent's encryption public key with
// the given AAD (guide §8; AAD strings per guide 8). rnd supplies the
// ephemeral key.
func SealValue(agentEncPub []byte, aad string, plaintext []byte, rnd io.Reader) (apitypes.SealedValue, error) {
	return seal.Seal(agentEncPub, plaintext, []byte(aad), rnd)
}

// SealForAgent fetches the agent's encryption public key from
// AgentInfo().PublicKeys.Enc and seals plaintext to it with the given
// AAD. The caller-supplied AAD must equal the guide 8 string for the
// value being sealed.
func SealForAgent(ctx context.Context, c *client.Client, aad string, plaintext []byte, rnd io.Reader) (apitypes.SealedValue, error) {
	info, err := c.AgentInfo(ctx)
	if err != nil {
		return apitypes.SealedValue{}, err
	}
	pub, err := decodeBase64(info.PublicKeys.Enc)
	if err != nil {
		return apitypes.SealedValue{}, err
	}
	return seal.Seal(pub, plaintext, []byte(aad), rnd)
}
