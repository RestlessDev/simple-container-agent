// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"errors"
	"testing"

	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// secretReq is happyReq plus a compose secret fed from the env_secret.
func secretReq(t *testing.T, env *testEnv) apitypes.DeploymentRequest {
	t.Helper()
	req := happyReq()
	req.EnvSecret = sealedEnv(t, env.sealer, "app-1", map[string]string{"db_password": "hunter2"})
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    secrets:
      - db_password
secrets:
  db_password:
    file: /dev/null
`
	return req
}

// threeReq is happyReq with a third service, so container/start
// failures can hit the middle of a three-container stack.
func threeReq() apitypes.DeploymentRequest {
	req := happyReq()
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
  db:
    image: docker.io/library/postgres:16
  cache:
    image: docker.io/library/redis:7
`
	return req
}

// assertRolledBack checks the post-failure invariants: the deployment
// row is failed with last_error, no Podman resources remain, and the
// host ports are released.
func assertRolledBack(t *testing.T, env *testEnv, depID string) {
	t.Helper()
	dep, err := env.st.GetDeployment(context.Background(), depID)
	if err != nil {
		t.Fatalf("GetDeployment: %v", err)
	}
	if dep.State != apitypes.StateFailed {
		t.Fatalf("deployment state = %s, want failed", dep.State)
	}
	if string(dep.LastErrorJSON) == "null" {
		t.Fatalf("last_error not set on failed deployment")
	}
	cs, nets, vols, secs := env.fake.Counts()
	if cs != 0 || nets != 0 || vols != 0 || secs != 0 {
		t.Fatalf("resources after rollback = %d/%d/%d/%d, want 0/0/0/0", cs, nets, vols, secs)
	}
	allocs, err := env.alloc.ForDeployment(context.Background(), depID)
	if err != nil {
		t.Fatalf("ForDeployment: %v", err)
	}
	if len(allocs) != 0 {
		t.Fatalf("port allocations after rollback = %d, want 0", len(allocs))
	}
}

func TestCreate_RollbackMatrix(t *testing.T) {
	cases := []struct {
		name   string
		method string
		nth    int
		req    func(t *testing.T, env *testEnv) apitypes.DeploymentRequest
	}{
		{"pull image", "PullImage", 1, func(t *testing.T, env *testEnv) apitypes.DeploymentRequest {
			return happyReq()
		}},
		{"create secret", "CreateSecret", 1, secretReq},
		{"create network", "CreateNetwork", 1, func(t *testing.T, env *testEnv) apitypes.DeploymentRequest {
			return happyReq()
		}},
		{"create volume", "CreateVolume", 1, func(t *testing.T, env *testEnv) apitypes.DeploymentRequest {
			return happyReq()
		}},
		{"create container 2nd of 3", "CreateContainer", 2, func(t *testing.T, env *testEnv) apitypes.DeploymentRequest {
			return threeReq()
		}},
		{"start container 2nd of 3", "StartContainer", 2, func(t *testing.T, env *testEnv) apitypes.DeploymentRequest {
			return threeReq()
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEngine(t)
			env.fake.FailNth(tc.method, tc.nth, errors.New("boom"))
			op := createAndWait(t, env, tc.req(t, env))
			ed := opError(t, op)
			if ed.Code == "" {
				t.Fatalf("op failed without a canonical error")
			}
			assertRolledBack(t, env, "app-1")
		})
	}
}

func TestCreate_RollbackContinuesAfterCleanupError(t *testing.T) {
	env := newTestEngine(t)
	// The network removal fails, but the rest of the cleanup must run.
	env.fake.FailOn("RemoveNetwork", errors.New("network busy"))
	env.fake.FailOn("PullImage", errors.New("boom"))
	op := createAndWait(t, env, happyReq())
	opError(t, op)
	assertRolledBack(t, env, "app-1")
}
