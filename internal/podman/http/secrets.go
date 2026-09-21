// SPDX-License-Identifier: Apache-2.0

package http

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
)

// maxSecretNameLen is the libpod secret name limit; task 18 generates
// names scagent-<dep>-<name> which stay well under it.
const maxSecretNameLen = 253

// CreateSecret stores a secret with the file driver. The payload is sent
// as raw bytes (Content-Type application/octet-stream), never JSON, and
// never appears in any error message. Accepted risk (documented in
// doc.go): the file driver stores payloads unencrypted (root-only) under
// the graph root; the agent's own copy is encrypted at rest (task 07).
func (c *Client) CreateSecret(ctx context.Context, name string, data []byte) error {
	if name == "" || len(name) > maxSecretNameLen {
		return fmt.Errorf("podman: invalid secret name %q", name)
	}
	q := url.Values{"name": {name}, "driver": {"file"}}
	return c.doStatus(ctx, http.MethodPost, c.libpodPath("secrets/create"), q, data, nil, false, "application/octet-stream")
}

// RemoveSecret deletes the secret; 404 -> ErrNotFound.
func (c *Client) RemoveSecret(ctx context.Context, name string) error {
	return c.do(ctx, http.MethodDelete, c.libpodPath("secrets/"+name), nil, nil, nil)
}
