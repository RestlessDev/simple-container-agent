// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/seal"
	"github.com/RestlessDev/simple-container-agent/internal/secret"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// atRestEnc is the marker in the Enc field of a sealed value that has
// been re-encrypted at rest under the local data key.
const atRestEnc = "atrest"

// openEnvSecret opens env_secret.sealed with the guide AAD
// <deployment_id>|env_secret and returns the plaintext JSON object.
func (e *Engine) openEnvSecret(r *run) (map[string]string, error) {
	if r.req.EnvSecret == nil {
		return nil, nil
	}
	plain, err := e.deps.Sealer.Open(r.req.EnvSecret.Sealed, seal.AADEnvSecret(r.depID))
	if err != nil {
		return nil, apierr.NewCode(apierr.InvalidSealedValue, "invalid env_secret").
			WithDetails("parameter", "env_secret")
	}
	var out map[string]string
	if err := json.Unmarshal(plain, &out); err != nil {
		clear(plain)
		return nil, apierr.NewCode(apierr.InvalidSealedValue, "invalid env_secret").
			WithDetails("parameter", "env_secret")
	}
	clear(plain)
	return out, nil
}

// openRegistryAuth opens every registry_auth entry with the per-server
// AAD <deployment_id>|registry_auth|<server> and keeps the plaintext
// keyed by the normalized server.
func (e *Engine) openRegistryAuth(r *run) error {
	r.registryPlain = make(map[string][]byte, len(r.req.RegistryAuth))
	for _, entry := range r.req.RegistryAuth {
		server := normalizeRegistry(entry.Server)
		plain, err := e.deps.Sealer.Open(entry.Sealed, seal.AADRegistryAuth(r.depID, server))
		if err != nil {
			return apierr.NewCode(apierr.InvalidSealedValue, "invalid registry_auth").
				WithDetails("parameter", "registry_auth."+server)
		}
		r.registryPlain[server] = plain
	}
	return nil
}

// atRestSeal re-encrypts the sealed secret fields of the spec under the
// local data key, so the DB stores only the at-rest encrypted copy.
func (e *Engine) atRestSeal(spec *apitypes.DeploymentRequest) error {
	if spec.EnvSecret != nil {
		blob, err := e.encryptAtRest(spec.EnvSecret.Sealed)
		if err != nil {
			return err
		}
		spec.EnvSecret.Sealed = blob
	}
	for i := range spec.RegistryAuth {
		blob, err := e.encryptAtRest(spec.RegistryAuth[i].Sealed)
		if err != nil {
			return err
		}
		spec.RegistryAuth[i].Sealed = blob
	}
	return nil
}

// encryptAtRest encrypts a sealed value under the local data key.
func (e *Engine) encryptAtRest(sv apitypes.SealedValue) (apitypes.SealedValue, error) {
	b, err := json.Marshal(sv)
	if err != nil {
		return apitypes.SealedValue{}, err
	}
	blob, err := e.deps.AtRest.Encrypt(b, []byte(atRestAAD), e.deps.Rand)
	if err != nil {
		return apitypes.SealedValue{}, err
	}
	return apitypes.SealedValue{V: 1, Enc: atRestEnc, CT: base64.StdEncoding.EncodeToString(blob)}, nil
}

// atRestAAD is the AAD for at-rest encryption of spec secrets.
const atRestAAD = "scagent:spec-secret"

// decryptAtRest opens a value produced by encryptAtRest.
func (e *Engine) decryptAtRest(sv apitypes.SealedValue) (apitypes.SealedValue, error) {
	if sv.Enc != atRestEnc {
		return sv, nil
	}
	blob, err := base64.StdEncoding.DecodeString(sv.CT)
	if err != nil {
		return apitypes.SealedValue{}, err
	}
	plain, err := e.deps.AtRest.Decrypt(blob, []byte(atRestAAD))
	if err != nil {
		// With features.persist_secrets: false the data key lives in
		// /run and is gone after a reboot; the CP must re-send.
		return apitypes.SealedValue{}, errSecretsNotHeld()
	}
	var out apitypes.SealedValue
	if err := json.Unmarshal(plain, &out); err != nil {
		return apitypes.SealedValue{}, err
	}
	return out, nil
}

// errSecretsNotHeld is returned when a stored secret cannot be opened
// with the current at-rest key (features.persist_secrets: false after a
// reboot, or a replaced key file).
func errSecretsNotHeld() error {
	return apierr.NewCode(apierr.Conflict,
		"the agent no longer holds this deployment's secrets (features.persist_secrets is false and the host "+
			"restarted); re-send env_secret and registry_auth with PUT /v1/deployments/{id}").
		WithDetails("reason", "secrets_not_held")
}

// isSecretsNotHeld reports whether err is errSecretsNotHeld.
func isSecretsNotHeld(err error) bool {
	var ae *apierr.Error
	return errors.As(err, &ae) && ae.Details["reason"] == "secrets_not_held"
}

// secretsHeld reports whether the deployment's stored secrets can be
// opened with the current at-rest key.
func (e *Engine) secretsHeld(ctx context.Context, depID string) bool {
	_, err := e.loadSpec(ctx, depID)
	return !isSecretsNotHeld(err)
}

// secretString wraps a plaintext password in the redacting type.
func secretString(s string) secret.String { return secret.String(s) }
