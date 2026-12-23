// SPDX-License-Identifier: Apache-2.0

package podman_test

import (
	"errors"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/podman"
)

func TestAPIError_Is(t *testing.T) {
	for _, c := range []struct {
		status             int
		message            string
		notFound, conflict bool
	}{
		{404, "no such container", true, false},
		{409, "name taken", false, true},
		{500, "secret name in use", false, true},
		{500, "volume is being used by a container", false, true},
		{500, "network already exists", false, true},
		{500, "disk is full", false, false},
		{400, "already exists", false, false},
	} {
		err := error(&podman.APIError{Status: c.status, Message: c.message})
		if errors.Is(err, podman.ErrNotFound) != c.notFound || errors.Is(err, podman.ErrConflict) != c.conflict {
			t.Errorf("%v: not found %v, conflict %v", err, !c.notFound, !c.conflict)
		}
	}
}
