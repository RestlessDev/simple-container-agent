// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/atrest"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func secretEnvReq(t *testing.T, env *testEnv, pw string) apitypes.DeploymentRequest {
	t.Helper()
	req := happyReq()
	req.EnvSecret = sealedEnv(t, env.sealer, "app-1", map[string]string{"DB_PASSWORD": pw})
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    environment:
      DB_PASSWORD: ${DB_PASSWORD}
`
	return req
}

// features.persist_secrets: false keeps the at-rest key in /run, so after
// a reboot the stored secrets cannot be opened: operations that need them
// fail with 409 conflict (details.reason secrets_not_held) and a PUT that
// re-sends the secrets recovers.
func TestSecretsNotHeldAfterKeyLoss(t *testing.T) {
	env := newTestEngine(t)
	if op := createAndWait(t, env, secretEnvReq(t, env, "hunter2")); op.State != apitypes.OpSucceeded {
		t.Fatalf("create = %s %s", op.State, op.ErrorJSON)
	}
	// Reboot: a fresh runtime key.
	env.e.deps.AtRest = atrest.NewBox([32]byte{9, 9, 9})

	op := redeployAndWait(t, env, "app-1", "", false)
	ed := opError(t, op)
	if ed.Code != apierr.Conflict || ed.Details["reason"] != "secrets_not_held" {
		t.Fatalf("redeploy error = %+v, want conflict/secrets_not_held", ed)
	}

	op = updateAndWait(t, env, "app-1", secretEnvReq(t, env, "hunter3"), UpdateOptions{})
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("update with re-sent secrets = %s %s", op.State, op.ErrorJSON)
	}
	if op := redeployAndWait(t, env, "app-1", "", false); op.State != apitypes.OpSucceeded {
		t.Fatalf("redeploy after re-send = %s %s", op.State, op.ErrorJSON)
	}
}
