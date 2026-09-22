// SPDX-License-Identifier: Apache-2.0

package podman

import (
	"context"
	"time"
)

// Client is the agent's interface to container operations. The in-memory
// fake (fake.go) implements it for unit tests; tasks 13-15 implement it
// against the real libpod REST API. Business logic depends on this
// interface, never on a concrete type.
type Client interface {
	Ping(ctx context.Context) error
	Version(ctx context.Context) (VersionInfo, error)
	PullImage(ctx context.Context, ref string, auth *RegistryAuth) (digest string, err error)
	InspectImage(ctx context.Context, ref string) (ImageInfo, error)
	RemoveImage(ctx context.Context, ref string, force bool) error
	PruneImages(ctx context.Context) (freed int64, err error)
	CreateNetwork(ctx context.Context, s NetworkSpec) (NetworkInfo, error)
	InspectNetwork(ctx context.Context, name string) (NetworkInfo, error)
	RemoveNetwork(ctx context.Context, name string) error
	ListNetworks(ctx context.Context) ([]NetworkInfo, error)
	CreateVolume(ctx context.Context, s VolumeSpec) (VolumeInfo, error)
	RemoveVolume(ctx context.Context, name string, force bool) error
	ListVolumes(ctx context.Context) ([]VolumeInfo, error)
	CreateSecret(ctx context.Context, name string, data []byte) error
	RemoveSecret(ctx context.Context, name string) error
	ListSecrets(ctx context.Context) ([]SecretInfo, error)
	CreateContainer(ctx context.Context, s ContainerSpec) (id string, err error)
	StartContainer(ctx context.Context, id string) error
	StopContainer(ctx context.Context, id string, timeoutSec int) error
	RestartContainer(ctx context.Context, id string, timeoutSec int) error
	RemoveContainer(ctx context.Context, id string, force bool) error
	UpdateLimits(ctx context.Context, id string, s ContainerSpec) error     // live cgroup update; unsupported runtimes fail
	InspectContainer(ctx context.Context, id string) (ContainerInfo, error) // ErrNotFound (errors.Is) when absent
	ListContainers(ctx context.Context, labels map[string]string) ([]ContainerInfo, error)
	Logs(ctx context.Context, id string, o LogOptions) (<-chan LogLine, error)
	Stats(ctx context.Context, id string) (ContainerStats, error)
	Exec(ctx context.Context, id string, s ExecSpec) (ExecResult, error)
	Events(ctx context.Context, since time.Time) (<-chan Event, error)
}
