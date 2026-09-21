// SPDX-License-Identifier: Apache-2.0

package http

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/RestlessDev/simple-container-agent/code/internal/podman"
)

// PullImage streams the pull NDJSON (HTTP 200 does not mean success: an
// {"error":...} line inside the stream is a failure) and resolves the
// digest through InspectImage's RepoDigests. The client timeout is NOT
// applied — long pulls use the caller's context.
func (c *Client) PullImage(ctx context.Context, ref string, auth *podman.RegistryAuth) (string, error) {
	q := url.Values{"reference": {ref}, "policy": {"always"}}
	headers := map[string]string{}
	if auth != nil {
		hdr, err := registryAuthHeader(auth)
		if err != nil {
			return "", err
		}
		headers["X-Registry-Auth"] = hdr
	}
	resp, err := c.doStream(ctx, http.MethodPost, c.libpodPath("images/pull"), q, nil, headers)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64<<10), 1<<20)
	var pullErr error
	var images []string
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var obj struct {
			Error  string   `json:"error"`
			Images []string `json:"images"`
		}
		if err := json.Unmarshal(line, &obj); err != nil {
			continue // progress/status lines we do not decode
		}
		if obj.Error != "" {
			pullErr = &podman.APIError{Status: resp.StatusCode, Message: obj.Error}
		}
		if len(obj.Images) > 0 {
			images = append(images, obj.Images...)
		}
	}
	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("podman: reading pull stream: %w", err)
	}
	if pullErr != nil {
		return "", pullErr
	}
	if len(images) == 0 {
		return "", fmt.Errorf("podman: pull of %s ended without an image id", ref)
	}
	info, err := c.InspectImage(ctx, ref)
	if err != nil {
		return "", err
	}
	return info.Digest, nil
}

// registryAuthHeader builds the X-Registry-Auth header value
// (base64url of {"username","password","serveraddress"}) just-in-time
// from the revealed secret; the value never outlives the call.
func registryAuthHeader(auth *podman.RegistryAuth) (string, error) {
	payload := map[string]string{
		"username":      auth.Username,
		"password":      auth.Password.Reveal(),
		"serveraddress": auth.Server,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return base64.URLEncoding.EncodeToString(b), nil
}

// InspectImage maps GET /images/<ref>/json.
func (c *Client) InspectImage(ctx context.Context, ref string) (podman.ImageInfo, error) {
	var raw struct {
		Id          string   `json:"Id"`
		RepoDigests []string `json:"RepoDigests"`
		Size        int64    `json:"Size"`
	}
	if err := c.do(ctx, http.MethodGet, c.libpodPath("images/"+ref+"/json"), nil, nil, &raw); err != nil {
		return podman.ImageInfo{}, err
	}
	return podman.ImageInfo{
		ID:          raw.Id,
		Digest:      digestFromRepoDigests(ref, raw.RepoDigests),
		RepoDigests: raw.RepoDigests,
		Size:        raw.Size,
	}, nil
}

// RemoveImage deletes the image; 404 -> ErrNotFound, 409 -> ErrConflict
// (in use).
func (c *Client) RemoveImage(ctx context.Context, ref string, force bool) error {
	q := url.Values{"force": {strconv.FormatBool(force)}}
	return c.do(ctx, http.MethodDelete, c.libpodPath("images/"+ref), q, nil, nil)
}

// PruneImages removes unused images and returns the freed bytes.
func (c *Client) PruneImages(ctx context.Context) (int64, error) {
	q := url.Values{"all": {"false"}}
	var raw []struct {
		Size int64 `json:"Size"`
	}
	if err := c.do(ctx, http.MethodPost, c.libpodPath("images/prune"), q, nil, &raw); err != nil {
		return 0, err
	}
	var freed int64
	for _, r := range raw {
		freed += r.Size
	}
	return freed, nil
}

// digestFromRepoDigests returns the "sha256:..." part of the RepoDigest
// whose repository matches ref (e.g. ref "alpine:3.20" matches
// "docker.io/library/alpine@sha256:..."), falling back to the first
// entry.
func digestFromRepoDigests(ref string, digests []string) string {
	repo := ref
	if i := strings.LastIndex(repo, ":"); i > 0 && !strings.Contains(repo[i:], "/") {
		repo = repo[:i]
	}
	for _, d := range digests {
		at := strings.LastIndex(d, "@")
		if at < 0 {
			continue
		}
		dRepo, dDigest := d[:at], d[at+1:]
		if dRepo == repo || strings.HasSuffix(dRepo, "/"+repo) {
			return dDigest
		}
	}
	if len(digests) > 0 {
		if at := strings.LastIndex(digests[0], "@"); at >= 0 {
			return digests[0][at+1:]
		}
	}
	return ""
}
