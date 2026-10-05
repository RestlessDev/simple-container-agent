// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// GetOperation returns one operation (guide §9.3).
func (c *Client) GetOperation(ctx context.Context, id string) (*apitypes.Operation, error) {
	var out apitypes.Operation
	if err := c.do(ctx, "GET", "/v1/operations/"+id, nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
