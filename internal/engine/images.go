// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"errors"
	"strings"
	"sync"

	"github.com/RestlessDev/simple-container-agent/internal/podman"
)

// imageHolds counts, per image, the running operations that need it
// between the pull and their container's creation. Podman refuses to
// remove an image only once a container uses it.
type imageHolds struct {
	mu   sync.Mutex
	held map[string]int
}

// hold keeps the image of ref until the returned function is called. It
// waits for a removal that is under way, so a pull that follows it
// fetches the image again.
func (h *imageHolds) hold(ref string) (release func()) {
	key := imageKey(ref)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.held == nil {
		h.held = map[string]int{}
	}
	h.held[key]++
	return func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.held[key]--; h.held[key] == 0 {
			delete(h.held, key)
		}
	}
}

// imageKey spells out the registry, namespace and tag that a short image
// reference leaves to defaults, so two spellings of one image compare
// equal.
func imageKey(ref string) string {
	first, _, qualified := strings.Cut(ref, "/")
	switch {
	case !qualified:
		ref = "docker.io/library/" + ref
	case !strings.ContainsAny(first, ".:") && first != "localhost":
		ref = "docker.io/" + ref
	}
	if name := ref[strings.LastIndex(ref, "/")+1:]; !strings.ContainsAny(name, ":@") {
		ref += ":latest"
	}
	return ref
}

// removeUnusedImage removes a deleted deployment's image unless a running
// operation holds it or another deployment runs from it, and reports
// whether it did. Whoever is last removes it.
func (e *Engine) removeUnusedImage(ctx context.Context, depID, ref string) (bool, error) {
	// Held until Podman answers: no operation can start to rely on the
	// image between the check and the removal.
	e.images.mu.Lock()
	defer e.images.mu.Unlock()
	if e.images.held[imageKey(ref)] > 0 {
		return false, nil
	}
	used, err := e.deps.Store.ImagesOfOthers(ctx, depID)
	if err != nil {
		return false, err
	}
	for _, u := range used {
		if imageKey(u) == imageKey(ref) {
			return false, nil
		}
	}
	err = e.deps.Podman.RemoveImage(ctx, ref, false)
	if errors.Is(err, podman.ErrNotFound) || errors.Is(err, podman.ErrConflict) {
		return false, nil
	}
	return err == nil, err
}
