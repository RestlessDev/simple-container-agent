// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"time"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// ListOptions filters GET /v1/deployments (guide §11.3).
type ListOptions struct {
	State    string
	Labels   map[string]string // all must match
	Hostname string
	Limit    int
	Cursor   string
}

// CreateDeployment creates a deployment (guide §11.1). With WithWait(),
// it polls the operation to completion and returns the finished
// operation. A request carrying RestoreFrom is a restore (guide §16.7).
func (c *Client) CreateDeployment(ctx context.Context, spec apitypes.DeploymentRequest, opts ...CallOption) (*apitypes.Operation, error) {
	co := &callOpts{}
	for _, o := range opts {
		o(co)
	}
	q := url.Values{}
	if co.wait {
		q.Set("wait", "true")
	}
	var out apitypes.Operation
	if err := c.do(ctx, "POST", "/v1/deployments", q, spec, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// DryRunDeployment validates a deployment without creating it (guide
// §11.1).
func (c *Client) DryRunDeployment(ctx context.Context, spec apitypes.DeploymentRequest) (*apitypes.DryRunResult, error) {
	q := url.Values{"dry_run": {"true"}}
	var out apitypes.DryRunResult
	if err := c.do(ctx, "POST", "/v1/deployments", q, spec, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ValidateCompose validates a compose file (guide §11.1).
func (c *Client) ValidateCompose(ctx context.Context, req apitypes.ComposeValidateRequest) (*apitypes.DryRunResult, error) {
	var out apitypes.DryRunResult
	if err := c.do(ctx, "POST", "/v1/compose/validate", nil, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListDeployments lists deployments (guide §11.3).
func (c *Client) ListDeployments(ctx context.Context, o ListOptions) (apitypes.List[apitypes.DeploymentSummary], error) {
	q := url.Values{}
	if o.State != "" {
		q.Set("state", o.State)
	}
	for k, v := range o.Labels {
		q.Add("label", k+"="+v)
	}
	if o.Hostname != "" {
		q.Set("hostname", o.Hostname)
	}
	if o.Limit > 0 {
		q.Set("limit", itoa(int64(o.Limit)))
	}
	if o.Cursor != "" {
		q.Set("cursor", o.Cursor)
	}
	var out apitypes.List[apitypes.DeploymentSummary]
	if err := c.do(ctx, "GET", "/v1/deployments", q, nil, &out); err != nil {
		return apitypes.List[apitypes.DeploymentSummary]{}, err
	}
	return out, nil
}

// GetDeployment returns one deployment (guide §11.3).
func (c *Client) GetDeployment(ctx context.Context, id string) (*apitypes.Deployment, error) {
	// GET /deployments/{id} returns the full object (guide §9.3), whose
	// per-service state is a map of ServiceStatus, not the summary's
	// string->string map. Decode into the Deployment type.
	var out apitypes.Deployment
	if err := c.do(ctx, "GET", "/v1/deployments/"+id, nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateDeployment fully replaces a deployment (guide §11.5).
func (c *Client) UpdateDeployment(ctx context.Context, id string, spec apitypes.DeploymentRequest) (*apitypes.Operation, error) {
	var out apitypes.Operation
	if err := c.do(ctx, "PUT", "/v1/deployments/"+id, nil, spec, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PatchDeployment applies a JSON Merge Patch (guide §11.5).
func (c *Client) PatchDeployment(ctx context.Context, id string, patch apitypes.DeploymentPatch) (*apitypes.Operation, error) {
	var out apitypes.Operation
	if err := c.do(ctx, "PATCH", "/v1/deployments/"+id, nil, patch, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PutHostnames sets a deployment's hostnames (guide §11.3). With
// WithWait(), the patch operation runs to completion before returning.
func (c *Client) PutHostnames(ctx context.Context, id string, req apitypes.HostnamesRequest, opts ...CallOption) error {
	q := url.Values{}
	co := &callOpts{}
	for _, o := range opts {
		o(co)
	}
	if co.wait {
		q.Set("wait", "true")
	}
	return c.do(ctx, "PUT", "/v1/deployments/"+id+"/hostnames", q, req, nil)
}

// StartDeployment starts a deployment or one service (guide §11.4).
func (c *Client) StartDeployment(ctx context.Context, id string, opts ...CallOption) (*apitypes.Operation, error) {
	return c.lifecycle(ctx, "start", id, nil, opts...)
}

// StopDeployment stops a deployment or one service (guide §11.4). The
// optional timeout_s is the graceful-stop timeout.
func (c *Client) StopDeployment(ctx context.Context, id string, timeoutS *int, opts ...CallOption) (*apitypes.Operation, error) {
	body := map[string]any{}
	if timeoutS != nil {
		body["timeout_s"] = *timeoutS
	}
	return c.lifecycle(ctx, "stop", id, body, opts...)
}

// RestartDeployment restarts a deployment or one service (guide §11.4).
func (c *Client) RestartDeployment(ctx context.Context, id string, opts ...CallOption) (*apitypes.Operation, error) {
	return c.lifecycle(ctx, "restart", id, nil, opts...)
}

func (c *Client) lifecycle(ctx context.Context, verb, id string, body any, opts ...CallOption) (*apitypes.Operation, error) {
	co := &callOpts{}
	for _, o := range opts {
		o(co)
	}
	q := url.Values{}
	if co.service != "" {
		q.Set("service", co.service)
	}
	if co.wait {
		q.Set("wait", "true")
	}
	var out apitypes.Operation
	if err := c.do(ctx, "POST", "/v1/deployments/"+id+"/"+verb, q, body, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// RedeployDeployment redeploys a deployment (guide §11.4). pull forces a
// fresh image pull.
func (c *Client) RedeployDeployment(ctx context.Context, id string, pull bool) (*apitypes.Operation, error) {
	var out apitypes.Operation
	body := map[string]bool{"pull": pull}
	if err := c.do(ctx, "POST", "/v1/deployments/"+id+"/redeploy", nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteDeployment deletes a deployment (guide §11.4) and its volumes,
// unless WithPurgeVolumes(false) keeps them.
func (c *Client) DeleteDeployment(ctx context.Context, id string, opts ...CallOption) (*apitypes.Operation, error) {
	co := &callOpts{}
	for _, o := range opts {
		o(co)
	}
	q := url.Values{}
	if co.purgeVolumes != nil {
		q.Set("purge_volumes", strconv.FormatBool(*co.purgeVolumes))
	}
	var out apitypes.Operation
	if err := c.do(ctx, "DELETE", "/v1/deployments/"+id, q, nil, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// Exec runs a command in a deployment's service (guide §11.6).
func (c *Client) Exec(ctx context.Context, id string, req apitypes.ExecRequest) (*apitypes.Operation, error) {
	var out apitypes.Operation
	if err := c.do(ctx, "POST", "/v1/deployments/"+id+"/exec", nil, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListHostnames returns the full hostname table (guide §11.3).
func (c *Client) ListHostnames(ctx context.Context) ([]apitypes.HostnameRow, error) {
	var out apitypes.List[apitypes.HostnameRow]
	if err := c.do(ctx, "GET", "/v1/hostnames", nil, nil, &out); err != nil {
		return nil, err
	}
	return out.Items, nil
}

// GetHostname resolves one hostname (guide §11.3). The response is a
// list so the client can forward-match into it and return the exact row.
func (c *Client) GetHostname(ctx context.Context, name string) (*apitypes.HostnameRow, error) {
	var list apitypes.List[apitypes.HostnameRow]
	if err := c.do(ctx, "GET", "/v1/hostnames/"+name, nil, nil, &list); err != nil {
		return nil, err
	}
	if len(list.Items) == 0 {
		return nil, errors.New("client: no matching hostname row")
	}
	row := list.Items[0]
	return &row, nil
}

// WaitOperation polls an operation until it reaches a terminal state
// (succeeded or failed), then returns it. poll is the interval between
// polls (0 = 500 ms).
func (c *Client) WaitOperation(ctx context.Context, id string, poll time.Duration) (*apitypes.Operation, error) {
	if poll <= 0 {
		poll = 500 * time.Millisecond
	}
	for {
		op, err := c.GetOperation(ctx, id)
		if err != nil {
			return nil, err
		}
		if op.State == apitypes.OpSucceeded || op.State == apitypes.OpFailed {
			return op, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(poll):
		}
	}
}
