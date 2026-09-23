// SPDX-License-Identifier: Apache-2.0

package register

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
)

// ConfigPuller fetches the signed fleet-config bundle from the CP
// (guide §5.4): at startup, every heartbeat interval, and immediately
// when a heartbeat reports a newer generation. The ETag is stored only
// after a successful apply.
type ConfigPuller struct {
	HTTP     *http.Client
	Signer   *Signer
	Store    *IdentityStore
	Applier  ConfigApplier
	Clock    sys.Clock
	Log      *slog.Logger
	Interval func() time.Duration
	// ETagStore persists the last applied bundle's ETag ("" = none).
	ETagStore interface {
		GetETag(ctx context.Context) (string, error)
		SetETag(ctx context.Context, etag string) error
	}
}

// Run pulls at startup and then every interval until ctx is cancelled.
func (p *ConfigPuller) Run(ctx context.Context) {
	if err := p.PullNow(ctx); err != nil {
		p.Log.Error("config pull: startup", "err", err)
	}
	interval := p.Interval()
	if interval <= 0 {
		interval = DefaultHeartbeatInterval
	}
	ticker := p.Clock.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C():
		}
		if err := p.PullNow(ctx); err != nil {
			p.Log.Error("config pull", "err", err)
		}
	}
}

// PullNow fetches and applies the fleet config once. 304 (unchanged) is
// a no-op; a 200 is applied and its ETag stored only on success.
func (p *ConfigPuller) PullNow(ctx context.Context) error {
	rec, ok, err := p.Store.Get(ctx)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("config pull: not registered")
	}
	etag, err := p.ETagStore.GetETag(ctx)
	if err != nil {
		return err
	}
	u := strings.TrimSuffix(rec.CPURL, "/") + "/api/agents/" + rec.AgentID + "/config"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if err := p.Signer.Sign(req, nil); err != nil {
		return err
	}
	resp, err := p.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusNotModified:
		return nil
	case http.StatusOK:
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return err
		}
		if _, _, err := p.Applier.Apply(ctx, body, "pull"); err != nil {
			return fmt.Errorf("config pull: apply: %w", err)
		}
		if newETag := resp.Header.Get("ETag"); newETag != "" {
			if err := p.ETagStore.SetETag(ctx, newETag); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("config pull: CP returned %d", resp.StatusCode)
	}
}

// ETagStore is a small kv-backed ETag store.
type kvETagStore struct {
	store interface {
		KVGet(ctx context.Context, key string) ([]byte, error)
		KVPut(ctx context.Context, key string, val []byte) error
	}
}

// NewKVETagStore wraps a state store's kv table.
func NewKVETagStore(st interface {
	KVGet(ctx context.Context, key string) ([]byte, error)
	KVPut(ctx context.Context, key string, val []byte) error
}) *kvETagStore {
	return &kvETagStore{store: st}
}

// GetETag implements the ETagStore interface.
func (s *kvETagStore) GetETag(ctx context.Context) (string, error) {
	b, err := s.store.KVGet(ctx, "fleet_config_etag")
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			return "", nil
		}
		return "", err
	}
	return string(b), nil
}

// SetETag implements the ETagStore interface.
func (s *kvETagStore) SetETag(ctx context.Context, etag string) error {
	return s.store.KVPut(ctx, "fleet_config_etag", []byte(etag))
}
