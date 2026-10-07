// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"fmt"

	"github.com/RestlessDev/simple-container-agent/internal/cpclient"
	"github.com/RestlessDev/simple-container-agent/internal/register"
)

// registerApplier is what the register flow needs from the fleet
// config manager: apply a bundle and reload the CP keys.
type registerApplier interface {
	register.ConfigApplier
	register.KeyLoader
}

// Register runs the first-boot registration flow (guide §5.3) with the
// app's wired components: identity keys, state store, facts source and
// the fleet config applier. The fleet config from the registration
// response is applied before any port opens (task 36 step 6b).
func (a *App) Register(ctx context.Context, in register.Input) (register.Result, error) {
	applier, ok := a.deps.Fleet.(registerApplier)
	if !ok {
		return register.Result{}, fmt.Errorf("app: fleet config applier unavailable")
	}
	r := &register.Registrar{
		HTTP:     cpclient.NewHTTPClient(""),
		Keys:     a.deps.Identity,
		Store:    a.deps.Reg,
		Applier:  applier,
		LoadKeys: applier,
		PostApply: func(ctx context.Context) error {
			if a.deps.DirectMode {
				// Direct mode has no WireGuard tunnel to bring up;
				// the agent listens on the configured address instead.
				return nil
			}
			return a.deps.WG.Up(ctx)
		},
		Clock: a.deps.Clock,
		Rnd:   a.deps.Rnd,
		Facts: newHostInfo(a.deps.Cfg),
		Host:  a.deps.IDSource,
		Log:   a.log,
		FS:    register.OSFS{},
	}
	if in.DevMode {
		r.HTTP = cpclient.NewInsecureClient()
	}
	return r.Register(ctx, in)
}
