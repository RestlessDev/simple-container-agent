// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/seal"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// sealSecrets seals the NAME=@file secrets into a single SealedValue
// using the agent's public encryption key (guide §11.1 env_secret). The
// plaintext is a JSON object mapping each secret name to its value.
func sealSecrets(g *globalFlags, deploymentID string, secrets []string) (apitypes.SealedValue, error) {
	c, err := newClient(g)
	if err != nil {
		return apitypes.SealedValue{}, err
	}
	info, err := c.AgentInfo(context.Background())
	if err != nil {
		return apitypes.SealedValue{}, fmt.Errorf("fetch agent enc key: %w", err)
	}
	encPub, err := base64.StdEncoding.DecodeString(info.PublicKeys.Enc)
	if err != nil {
		return apitypes.SealedValue{}, fmt.Errorf("decode agent enc key: %w", err)
	}
	plain := make(map[string]string, len(secrets))
	for _, s := range secrets {
		name, path, ok := strings.Cut(s, "=")
		if !ok || !strings.HasPrefix(path, "@") {
			return apitypes.SealedValue{}, fmt.Errorf("--secret must be NAME=@file, got %q", s)
		}
		val, err := os.ReadFile(strings.TrimPrefix(path, "@"))
		if err != nil {
			return apitypes.SealedValue{}, fmt.Errorf("read secret %s: %w", name, err)
		}
		plain[name] = string(val)
	}
	body, err := json.Marshal(plain)
	if err != nil {
		return apitypes.SealedValue{}, err
	}
	return seal.Seal(encPub, body, seal.AADEnvSecret(deploymentID), rand.Reader)
}
