// SPDX-License-Identifier: Apache-2.0

package podman

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/sys"
)

// Fake is an in-memory Client used by every engine/reconciler unit test.
// It behaves like Podman where it matters: names are unique per kind
// (duplicates are ErrConflict), a network with attached containers
// cannot be removed, a volume in use cannot be removed, an image in use
// cannot be removed without force, and a running container cannot be
// removed without force. It is safe for concurrent use and deterministic
// (List* results are sorted by name).
//
// The fake simulates one piece of container output: a container whose
// Command is exactly ["echo", text] produces one stdout log line "text"
// when started, so the conformance Logs test runs identically against
// the real client.
type Fake struct {
	mu         sync.Mutex
	clk        sys.Clock
	images     map[string]*fakeImage
	networks   map[string]*fakeNetwork
	volumes    map[string]*fakeVolume
	secrets    map[string][]byte
	containers map[string]*fakeContainer
	byName     map[string]string
	nextID     map[string]int
	calls      []string
	failOn     map[string]error
	failOnce   map[string]error
	failNth    map[string]failNth
	logLines   map[string][]LogLine
	logSubs    map[string][]*sub[LogLine]
	stats      map[string]ContainerStats
	execRes    map[string]ExecResult
	execCalls  []execCall
	blockExec  map[string]chan struct{}
	health     map[string]string
	stopTimes  map[string]int
	events     []Event
	eventSubs  []*sub[Event]
	// volumeRoot, when set, backs each volume with a real directory
	// (<root>/<name>/_data) so code that reads/writes volume data (backup
	// archiving, restore extraction) can run against the fake.
	volumeRoot string
}

// SetVolumeRoot backs volumes created from now on with real directories
// under dir (<dir>/<name>/_data); RemoveVolume deletes them.
func (f *Fake) SetVolumeRoot(dir string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.volumeRoot = dir
}

type fakeImage struct {
	info ImageInfo
}

type fakeNetwork struct {
	spec NetworkSpec
	id   string
}

type fakeVolume struct {
	spec       VolumeSpec
	mountpoint string
	marker     string
}

type fakeContainer struct {
	spec         ContainerSpec
	id           string
	state        string
	exitCode     int
	oomKilled    bool
	startedAt    time.Time
	finishedAt   time.Time
	restartCount int
	pid          int
	cgroupPath   string
}

// sub is a registered subscriber channel that can be closed exactly once
// while concurrent senders may still hold a reference.
type sub[T any] struct {
	mu     sync.Mutex
	ch     chan T
	closed bool
}

func (s *sub[T]) send(v T) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.ch <- v
	}
}

func (s *sub[T]) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.closed = true
		close(s.ch)
	}
}

// NewFake returns an empty fake. clk may be nil (real time is used).
func NewFake(clk sys.Clock) *Fake {
	if clk == nil {
		clk = sys.RealClock{}
	}
	return &Fake{
		clk:        clk,
		images:     make(map[string]*fakeImage),
		networks:   make(map[string]*fakeNetwork),
		volumes:    make(map[string]*fakeVolume),
		secrets:    make(map[string][]byte),
		containers: make(map[string]*fakeContainer),
		byName:     make(map[string]string),
		nextID:     make(map[string]int),
		failOn:     make(map[string]error),
		failOnce:   make(map[string]error),
		failNth:    make(map[string]failNth),
		logLines:   make(map[string][]LogLine),
		logSubs:    make(map[string][]*sub[LogLine]),
		stats:      make(map[string]ContainerStats),
		execRes:    make(map[string]ExecResult),
		blockExec:  make(map[string]chan struct{}),
		stopTimes:  make(map[string]int),
		health:     make(map[string]string),
	}
}

// failNth is a pending nth-call failure.
type failNth struct {
	n   int
	err error
}

// execCall is one recorded exec invocation.
type execCall struct {
	ID   string
	Argv []string
}

// fail returns the injected failure for method, consuming one-shot
// failures, or nil.
func (f *Fake) fail(method string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err, ok := f.failOnce[method]; ok {
		delete(f.failOnce, method)
		return err
	}
	if fn, ok := f.failNth[method]; ok {
		fn.n--
		if fn.n == 0 {
			delete(f.failNth, method)
			return fn.err
		}
		f.failNth[method] = fn
	}
	return f.failOn[method]
}

// record appends "Method:arg" to the call log.
func (f *Fake) record(method, arg string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recordLocked(method, arg)
}

// recordLocked appends "Method:arg" to the call log; the caller must
// hold f.mu.
func (f *Fake) recordLocked(method, arg string) {
	f.calls = append(f.calls, method+":"+arg)
}

// StopTimeouts returns the stop timeout recorded per container id
// (tests assert the grace-period resolution).
func (f *Fake) StopTimeouts() map[string]int {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[string]int, len(f.stopTimes))
	for id, t := range f.stopTimes {
		out[id] = t
	}
	return out
}

// imageBase strips a pinned digest (ref@sha256:...) from a ref.
func imageBase(ref string) string {
	if i := strings.Index(ref, "@"); i >= 0 {
		return ref[:i]
	}
	return ref
}

func (f *Fake) nextIDLocked(kind string) string {
	f.nextID[kind]++
	return fmt.Sprintf("fake-%s-%d", kind, f.nextID[kind])
}

func (f *Fake) notFound(msg string) error {
	return &APIError{Status: http.StatusNotFound, Message: msg}
}

func (f *Fake) conflict(msg string) error {
	return &APIError{Status: http.StatusConflict, Message: msg}
}

// Ping reports the fake is alive.
func (f *Fake) Ping(ctx context.Context) error {
	if err := f.fail("Ping"); err != nil {
		return err
	}
	f.record("Ping", "")
	return nil
}

// Version returns a canned version.
func (f *Fake) Version(ctx context.Context) (VersionInfo, error) {
	if err := f.fail("Version"); err != nil {
		return VersionInfo{}, err
	}
	f.record("Version", "")
	return VersionInfo{Version: "5.0.3", APIVersion: "5.0.0", GoVersion: "go1.25", OS: "linux", Arch: "amd64"}, nil
}

// PullImage stores the image under ref (idempotent) and returns a
// deterministic digest.
func (f *Fake) PullImage(ctx context.Context, ref string, auth *RegistryAuth) (string, error) {
	if err := f.fail("PullImage"); err != nil {
		return "", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if auth != nil {
		f.recordLocked("PullImageAuth", auth.Server)
	}
	if img, ok := f.images[ref]; ok {
		f.recordLocked("PullImage", ref)
		return img.info.Digest, nil
	}
	sum := sha256.Sum256([]byte(ref))
	digest := "sha256:" + hex.EncodeToString(sum[:])
	f.images[ref] = &fakeImage{info: ImageInfo{
		ID:          f.nextIDLocked("i"),
		Digest:      digest,
		RepoDigests: []string{ref},
		Size:        1234,
	}}
	f.recordLocked("PullImage", ref)
	return digest, nil
}

// SetImageDigest overrides the digest of a local image (redeploy tests
// simulate a new image push).
func (f *Fake) SetImageDigest(ref, digest string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if img, ok := f.images[ref]; ok {
		img.info.Digest = digest
	}
}

// InspectImage returns the image for ref, or ErrNotFound.
func (f *Fake) InspectImage(ctx context.Context, ref string) (ImageInfo, error) {
	if err := f.fail("InspectImage"); err != nil {
		return ImageInfo{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	img, ok := f.images[ref]
	if !ok {
		return ImageInfo{}, f.notFound("image not found: " + ref)
	}
	return img.info, nil
}

// RemoveImage removes the image unless a container uses it and force is
// false.
func (f *Fake) RemoveImage(ctx context.Context, ref string, force bool) error {
	if err := f.fail("RemoveImage"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.images[ref]; !ok {
		return f.notFound("image not found: " + ref)
	}
	if !force {
		for _, c := range f.containers {
			if imageBase(c.spec.Image) == imageBase(ref) {
				return f.conflict("image in use by container " + c.id)
			}
		}
	}
	delete(f.images, ref)
	f.recordLocked("RemoveImage", ref)
	return nil
}

// PruneImages removes images no container uses and returns the freed
// bytes.
func (f *Fake) PruneImages(ctx context.Context) (int64, error) {
	if err := f.fail("PruneImages"); err != nil {
		return 0, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var freed int64
	for ref, img := range f.images {
		inUse := false
		for _, c := range f.containers {
			if c.spec.Image == ref {
				inUse = true
				break
			}
		}
		if !inUse {
			freed += img.info.Size
			delete(f.images, ref)
		}
	}
	f.recordLocked("PruneImages", "")
	return freed, nil
}

// CreateNetwork creates a network; duplicate names are ErrConflict.
func (f *Fake) CreateNetwork(ctx context.Context, s NetworkSpec) (NetworkInfo, error) {
	if err := f.fail("CreateNetwork"); err != nil {
		return NetworkInfo{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.networks[s.Name]; ok {
		return NetworkInfo{}, f.conflict("network name already exists: " + s.Name)
	}
	subnet := s.Subnet
	if subnet == "" {
		subnet = "10.89.0.0/24"
	}
	id := f.nextIDLocked("n")
	f.networks[s.Name] = &fakeNetwork{spec: s, id: id}
	f.recordLocked("CreateNetwork", s.Name)
	return NetworkInfo{
		Name:      s.Name,
		ID:        id,
		Subnets:   []string{subnet},
		Gateway:   "10.89.0.1",
		Interface: fmt.Sprintf("podman%d", f.nextID["n"]),
	}, nil
}

// InspectNetwork returns the network, or ErrNotFound.
func (f *Fake) InspectNetwork(ctx context.Context, name string) (NetworkInfo, error) {
	if err := f.fail("InspectNetwork"); err != nil {
		return NetworkInfo{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	n, ok := f.networks[name]
	if !ok {
		return NetworkInfo{}, f.notFound("network not found: " + name)
	}
	subnet := n.spec.Subnet
	if subnet == "" {
		subnet = "10.89.0.0/24"
	}
	return NetworkInfo{
		Name:      name,
		ID:        n.id,
		Subnets:   []string{subnet},
		Gateway:   "10.89.0.1",
		Interface: "podman" + strings.TrimPrefix(n.id, "fake-n-"),
	}, nil
}

// RemoveNetwork fails while any container (even stopped) is attached.
func (f *Fake) RemoveNetwork(ctx context.Context, name string) error {
	if err := f.fail("RemoveNetwork"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.networks[name]; !ok {
		return f.notFound("network not found: " + name)
	}
	for _, c := range f.containers {
		for _, na := range c.spec.Networks {
			if na.Name == name {
				return f.conflict("network has containers")
			}
		}
	}
	delete(f.networks, name)
	f.recordLocked("RemoveNetwork", name)
	return nil
}

// ListNetworks returns every network.
func (f *Fake) ListNetworks(ctx context.Context) ([]NetworkInfo, error) {
	if err := f.fail("ListNetworks"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]NetworkInfo, 0, len(f.networks))
	for _, n := range f.networks {
		out = append(out, NetworkInfo{
			Name:   n.spec.Name,
			ID:     n.id,
			Labels: n.spec.Labels,
		})
	}
	return out, nil
}

// CreateVolume creates a volume; duplicate names are ErrConflict.
// SetVolumeMarker writes a marker into a volume (update tests assert
// volume data survives a spec change).
func (f *Fake) SetVolumeMarker(name, marker string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if v, ok := f.volumes[name]; ok {
		v.marker = marker
	}
}

// VolumeMarker returns the marker of a volume, or "".
func (f *Fake) VolumeMarker(name string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if v, ok := f.volumes[name]; ok {
		return v.marker
	}
	return ""
}

func (f *Fake) CreateVolume(ctx context.Context, s VolumeSpec) (VolumeInfo, error) {
	if err := f.fail("CreateVolume"); err != nil {
		return VolumeInfo{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.volumes[s.Name]; ok {
		return VolumeInfo{}, f.conflict("volume name already exists: " + s.Name)
	}
	mountpoint := "/var/lib/containers/storage/volumes/" + s.Name + "/_data"
	if f.volumeRoot != "" {
		mountpoint = filepath.Join(f.volumeRoot, s.Name, "_data")
		if err := os.MkdirAll(mountpoint, 0o755); err != nil {
			return VolumeInfo{}, err
		}
	}
	f.volumes[s.Name] = &fakeVolume{
		spec:       s,
		mountpoint: mountpoint,
	}
	f.recordLocked("CreateVolume", s.Name)
	return VolumeInfo{
		Name:       s.Name,
		Mountpoint: f.volumes[s.Name].mountpoint,
		Labels:     copyLabels(s.Labels),
	}, nil
}

// RemoveVolume fails while a container references it and force is false.
func (f *Fake) RemoveVolume(ctx context.Context, name string, force bool) error {
	if err := f.fail("RemoveVolume"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.volumes[name]; !ok {
		return f.notFound("volume not found: " + name)
	}
	if !force {
		for _, c := range f.containers {
			for _, m := range c.spec.Mounts {
				if m.Type == "volume" && m.Source == name {
					return f.conflict("volume in use by container " + c.id)
				}
			}
		}
	}
	if f.volumeRoot != "" {
		_ = os.RemoveAll(filepath.Join(f.volumeRoot, name))
	}
	delete(f.volumes, name)
	f.recordLocked("RemoveVolume", name)
	return nil
}

// ListVolumes returns every volume.
func (f *Fake) ListVolumes(ctx context.Context) ([]VolumeInfo, error) {
	if err := f.fail("ListVolumes"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]VolumeInfo, 0, len(f.volumes))
	for _, v := range f.volumes {
		out = append(out, VolumeInfo{
			Name:       v.spec.Name,
			Mountpoint: v.mountpoint,
			Labels:     v.spec.Labels,
		})
	}
	return out, nil
}

// CreateSecret stores a secret; duplicate names are ErrConflict.
func (f *Fake) CreateSecret(ctx context.Context, name string, data []byte) error {
	if err := f.fail("CreateSecret"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.secrets[name]; ok {
		return f.conflict("secret name already exists: " + name)
	}
	f.secrets[name] = append([]byte(nil), data...)
	f.recordLocked("CreateSecret", name)
	return nil
}

// RemoveSecret removes a secret, or ErrNotFound.
func (f *Fake) RemoveSecret(ctx context.Context, name string) error {
	if err := f.fail("RemoveSecret"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.secrets[name]; !ok {
		return f.notFound("secret not found: " + name)
	}
	delete(f.secrets, name)
	f.recordLocked("RemoveSecret", name)
	return nil
}

// ListSecrets returns every secret.
func (f *Fake) ListSecrets(ctx context.Context) ([]SecretInfo, error) {
	if err := f.fail("ListSecrets"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]SecretInfo, 0, len(f.secrets))
	for name := range f.secrets {
		out = append(out, SecretInfo{Name: name})
	}
	return out, nil
}

// CreateContainer validates the spec against the fake's state and
// creates the container in state "created". It fails if the image was
// never pulled, a referenced network/volume/secret does not exist, or
// the name is taken.
func (f *Fake) CreateContainer(ctx context.Context, s ContainerSpec) (string, error) {
	if err := f.fail("CreateContainer"); err != nil {
		return "", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.byName[s.Name]; ok {
		return "", f.conflict("container name already exists: " + s.Name)
	}
	if _, ok := f.images[s.Image]; !ok {
		// The engine pins images to a digest (ref@sha256:...) after
		// pulling; real podman resolves the digest, so look the base
		// ref up when the pinned ref is not present.
		base := imageBase(s.Image)
		if _, ok := f.images[base]; !ok {
			return "", f.notFound("image not found: " + s.Image)
		}
	}
	for _, na := range s.Networks {
		if _, ok := f.networks[na.Name]; !ok {
			return "", f.notFound("network not found: " + na.Name)
		}
	}
	for _, m := range s.Mounts {
		if m.Type == "volume" {
			if _, ok := f.volumes[m.Source]; !ok {
				return "", f.notFound("volume not found: " + m.Source)
			}
		}
	}
	for _, sec := range s.Secrets {
		if _, ok := f.secrets[sec.Name]; !ok {
			return "", f.notFound("secret not found: " + sec.Name)
		}
	}
	for _, sec := range s.SecretEnv {
		if _, ok := f.secrets[sec]; !ok {
			return "", f.notFound("secret not found: " + sec)
		}
	}
	id := f.nextIDLocked("c")
	f.containers[id] = &fakeContainer{spec: s, id: id, state: "created"}
	f.byName[s.Name] = id
	f.recordLocked("CreateContainer", s.Name)
	return id, nil
}

// StartContainer is a no-op on a running container; otherwise it moves
// the container to "running" and emits a start event.
func (f *Fake) StartContainer(ctx context.Context, id string) error {
	if err := f.fail("StartContainer"); err != nil {
		return err
	}
	f.mu.Lock()
	c, ok := f.containers[id]
	if !ok {
		f.mu.Unlock()
		return f.notFound("container not found: " + id)
	}
	if c.state == "running" {
		f.mu.Unlock()
		f.record("StartContainer", id)
		return nil
	}
	now := f.clk.Now()
	c.state = "running"
	if c.startedAt.IsZero() {
		c.startedAt = now
	}
	c.pid = 1000 + f.nextID["c"]
	c.cgroupPath = "/sys/fs/cgroup/libpod/" + id
	name := c.spec.Name
	// Simulate `echo` output so the conformance Logs test behaves like
	// the real client.
	if len(c.spec.Command) == 2 && c.spec.Command[0] == "echo" {
		f.logLines[id] = append(f.logLines[id], LogLine{Time: now, Stream: "stdout", Text: c.spec.Command[1]})
	}
	f.mu.Unlock()
	f.record("StartContainer", id)
	f.emit(Event{Type: "container", Action: "start", ID: id, Name: name, Time: now})
	return nil
}

// StopContainer is a no-op on a stopped container; otherwise it moves
// the container to "exited" and emits a die event.
func (f *Fake) StopContainer(ctx context.Context, id string, timeoutSec int) error {
	if err := f.fail("StopContainer"); err != nil {
		return err
	}
	f.mu.Lock()
	c, ok := f.containers[id]
	if !ok {
		f.mu.Unlock()
		return f.notFound("container not found: " + id)
	}
	f.stopTimes[id] = timeoutSec
	if c.state == "exited" || c.state == "stopped" {
		f.mu.Unlock()
		f.record("StopContainer", id)
		return nil
	}
	now := f.clk.Now()
	c.state = "exited"
	c.exitCode = 0
	c.finishedAt = now
	name := c.spec.Name
	f.mu.Unlock()
	f.record("StopContainer", id)
	f.emit(Event{Type: "container", Action: "die", ID: id, Name: name, Time: now, ExitCode: 0})
	return nil
}

// RestartContainer restarts the container (die then start events) and
// bumps the restart count.
func (f *Fake) RestartContainer(ctx context.Context, id string, timeoutSec int) error {
	if err := f.fail("RestartContainer"); err != nil {
		return err
	}
	f.mu.Lock()
	c, ok := f.containers[id]
	if !ok {
		f.mu.Unlock()
		return f.notFound("container not found: " + id)
	}
	now := f.clk.Now()
	wasRunning := c.state == "running"
	c.state = "running"
	if c.startedAt.IsZero() {
		c.startedAt = now
	}
	c.restartCount++
	name := c.spec.Name
	f.mu.Unlock()
	f.record("RestartContainer", id)
	if wasRunning {
		f.emit(Event{Type: "container", Action: "die", ID: id, Name: name, Time: now, ExitCode: 0})
	}
	f.emit(Event{Type: "container", Action: "start", ID: id, Name: name, Time: now})
	return nil
}

// RemoveContainer removes the container; a running container requires
// force.
func (f *Fake) RemoveContainer(ctx context.Context, id string, force bool) error {
	if err := f.fail("RemoveContainer"); err != nil {
		return err
	}
	f.mu.Lock()
	c, ok := f.containers[id]
	if !ok {
		f.mu.Unlock()
		return f.notFound("container not found: " + id)
	}
	if c.state == "running" && !force {
		f.mu.Unlock()
		return f.conflict("container is running: " + id)
	}
	name := c.spec.Name
	delete(f.containers, id)
	delete(f.byName, name)
	delete(f.logLines, id)
	delete(f.stats, id)
	delete(f.execRes, id)
	delete(f.health, id)
	f.mu.Unlock()
	f.record("RemoveContainer", id)
	f.emit(Event{Type: "container", Action: "remove", ID: id, Name: name, Time: f.clk.Now()})
	return nil
}

// InspectContainer returns a copy of the container, or ErrNotFound.
// Mutating the result does not affect the fake.
func (f *Fake) UpdateLimits(ctx context.Context, id string, s ContainerSpec) error {
	if err := f.fail("UpdateLimits"); err != nil {
		return err
	}
	f.mu.Lock()
	c, ok := f.containers[id]
	if !ok {
		f.mu.Unlock()
		return f.notFound("container not found: " + id)
	}
	c.spec.Limits = s.Limits
	f.mu.Unlock()
	f.record("UpdateLimits", id)
	return nil
}

func (f *Fake) InspectContainer(ctx context.Context, id string) (ContainerInfo, error) {
	if err := f.fail("InspectContainer"); err != nil {
		return ContainerInfo{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.containers[id]
	if !ok {
		return ContainerInfo{}, f.notFound("container not found: " + id)
	}
	networks := make([]string, 0, len(c.spec.Networks))
	for _, na := range c.spec.Networks {
		networks = append(networks, na.Name)
	}
	return ContainerInfo{
		ID:           c.id,
		Name:         c.spec.Name,
		Image:        c.spec.Image,
		State:        c.state,
		ExitCode:     c.exitCode,
		OOMKilled:    c.oomKilled,
		StartedAt:    c.startedAt,
		FinishedAt:   c.finishedAt,
		Health:       f.health[id],
		Labels:       copyLabels(c.spec.Labels),
		RestartCount: c.restartCount,
		Ports:        append([]PortPublish(nil), c.spec.Ports...),
		Networks:     networks,
		Pid:          c.pid,
		CgroupPath:   c.cgroupPath,
	}, nil
}

// ListContainers returns containers whose labels all match the filter
// (an empty filter matches everything), sorted by name.
func (f *Fake) ListContainers(ctx context.Context, labels map[string]string) ([]ContainerInfo, error) {
	if err := f.fail("ListContainers"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []ContainerInfo
	for _, c := range f.containers {
		if !labelsMatch(c.spec.Labels, labels) {
			continue
		}
		networks := make([]string, 0, len(c.spec.Networks))
		for _, na := range c.spec.Networks {
			networks = append(networks, na.Name)
		}
		out = append(out, ContainerInfo{
			ID:           c.id,
			Name:         c.spec.Name,
			Image:        c.spec.Image,
			State:        c.state,
			ExitCode:     c.exitCode,
			OOMKilled:    c.oomKilled,
			StartedAt:    c.startedAt,
			FinishedAt:   c.finishedAt,
			Health:       f.health[c.id],
			Labels:       copyLabels(c.spec.Labels),
			RestartCount: c.restartCount,
			Ports:        append([]PortPublish(nil), c.spec.Ports...),
			Networks:     networks,
			Pid:          c.pid,
			CgroupPath:   c.cgroupPath,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// SpecFor returns the spec the fake was given for a named container
// (test inspection of what the engine actually sent to podman).
func (f *Fake) SpecFor(name string) (ContainerSpec, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, ok := f.byName[name]
	if !ok {
		return ContainerSpec{}, false
	}
	return f.containers[id].spec, true
}

// Logs returns the container's log lines honoring Tail, Since/Until and
// Stdout/Stderr. With Follow the channel stays open until ctx is
// cancelled or CloseLogs is called.
func (f *Fake) Logs(ctx context.Context, id string, o LogOptions) (<-chan LogLine, error) {
	if err := f.fail("Logs"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	if _, ok := f.containers[id]; !ok {
		f.mu.Unlock()
		return nil, f.notFound("container not found: " + id)
	}
	lines := filterLogs(f.logLines[id], o)
	ch := make(chan LogLine, 64)
	if o.Follow {
		s := &sub[LogLine]{ch: ch}
		f.logSubs[id] = append(f.logSubs[id], s)
		f.mu.Unlock()
		go func() {
			<-ctx.Done()
			f.closeLogSub(id, s)
		}()
	} else {
		f.mu.Unlock()
	}
	for _, l := range lines {
		ch <- l
	}
	if !o.Follow {
		close(ch)
	}
	return ch, nil
}

func (f *Fake) closeLogSub(id string, s *sub[LogLine]) {
	f.mu.Lock()
	subs := f.logSubs[id]
	for i, x := range subs {
		if x == s {
			f.logSubs[id] = append(subs[:i], subs[i+1:]...)
			break
		}
	}
	f.mu.Unlock()
	s.close()
}

// filterLogs applies Tail, Since/Until and stream selection.
func filterLogs(lines []LogLine, o LogOptions) []LogLine {
	var out []LogLine
	for _, l := range lines {
		if !o.Since.IsZero() && l.Time.Before(o.Since) {
			continue
		}
		if !o.Until.IsZero() && l.Time.After(o.Until) {
			continue
		}
		// Both flags false means "all streams" (the real client always
		// requests both); otherwise include only requested streams.
		if o.Stdout || o.Stderr {
			if (o.Stdout && l.Stream == "stdout") || (o.Stderr && l.Stream == "stderr") {
				out = append(out, l)
			}
		} else {
			out = append(out, l)
		}
	}
	switch {
	case o.Tail < 0:
		return out
	case o.Tail == 0:
		return nil
	case len(out) > o.Tail:
		return out[len(out)-o.Tail:]
	}
	return out
}

// Stats returns the stats set with SetStats, or a zero sample.
func (f *Fake) Stats(ctx context.Context, id string) (ContainerStats, error) {
	if err := f.fail("Stats"); err != nil {
		return ContainerStats{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.containers[id]; !ok {
		return ContainerStats{}, f.notFound("container not found: " + id)
	}
	st, ok := f.stats[id]
	if !ok {
		st = ContainerStats{Time: f.clk.Now()}
	}
	return st, nil
}

// Exec returns the result set with SetExecResult, or a successful no-op
// (exit code 0, no output) so the conformance test behaves like the real
// client running `true`. Exec requires a running container.
func (f *Fake) Exec(ctx context.Context, id string, s ExecSpec) (ExecResult, error) {
	if err := f.fail("Exec"); err != nil {
		return ExecResult{}, err
	}
	f.mu.Lock()
	c, ok := f.containers[id]
	if !ok {
		f.mu.Unlock()
		return ExecResult{}, f.notFound("container not found: " + id)
	}
	if c.state != "running" {
		f.mu.Unlock()
		return ExecResult{}, f.conflict("container not running: " + id)
	}
	f.execCalls = append(f.execCalls, execCall{ID: id, Argv: append([]string(nil), s.Cmd...)})
	f.recordLocked("Exec", id)
	block, blocked := f.blockExec[id]
	f.mu.Unlock()
	if blocked {
		<-block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if r, ok := f.execRes[id]; ok {
		return r, nil
	}
	return ExecResult{ExitCode: 0}, nil
}

// ExecCalls returns the recorded exec invocations in call order.
func (f *Fake) ExecCalls() []execCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]execCall, 0, len(f.execCalls))
	for _, c := range f.execCalls {
		out = append(out, execCall{ID: c.ID, Argv: append([]string(nil), c.Argv...)})
	}
	return out
}

// BlockExec makes the next Exec on id block until ReleaseExec.
func (f *Fake) BlockExec(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.blockExec[id]; !ok {
		f.blockExec[id] = make(chan struct{})
	}
}

// ReleaseExec unblocks a blocked Exec on id.
func (f *Fake) ReleaseExec(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ch, ok := f.blockExec[id]; ok {
		close(ch)
		delete(f.blockExec, id)
	}
}

// Events returns stored events with Time >= since, then streams new
// events until ctx is cancelled.
func (f *Fake) Events(ctx context.Context, since time.Time) (<-chan Event, error) {
	if err := f.fail("Events"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	ch := make(chan Event, 64)
	s := &sub[Event]{ch: ch}
	f.eventSubs = append(f.eventSubs, s)
	var replay []Event
	for _, e := range f.events {
		if !e.Time.Before(since) {
			replay = append(replay, e)
		}
	}
	f.mu.Unlock()
	for _, e := range replay {
		s.send(e)
	}
	go func() {
		<-ctx.Done()
		f.closeEventSub(s)
	}()
	return ch, nil
}

func (f *Fake) closeEventSub(s *sub[Event]) {
	f.mu.Lock()
	for i, x := range f.eventSubs {
		if x == s {
			f.eventSubs = append(f.eventSubs[:i], f.eventSubs[i+1:]...)
			break
		}
	}
	f.mu.Unlock()
	s.close()
}

// emit appends e to the event log and broadcasts it to subscribers.
func (f *Fake) emit(e Event) {
	f.mu.Lock()
	// Like libpod, container events carry the container's labels.
	if e.Labels == nil {
		if c, ok := f.containers[e.ID]; ok {
			e.Labels = copyLabels(c.spec.Labels)
		}
	}
	f.events = append(f.events, e)
	subs := append([]*sub[Event](nil), f.eventSubs...)
	f.mu.Unlock()
	for _, s := range subs {
		s.send(e)
	}
}

// SetContainerState forces a container's state and exit code.
func (f *Fake) SetContainerState(id, state string, exitCode int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.containers[id]
	if !ok {
		return
	}
	now := f.clk.Now()
	c.state = state
	c.exitCode = exitCode
	switch state {
	case "running":
		if c.startedAt.IsZero() {
			c.startedAt = now
		}
	case "exited", "stopped", "dead":
		c.finishedAt = now
	}
}

// SetHealth sets the health status InspectContainer reports.
func (f *Fake) SetHealth(id, status string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.health[id] = status
}

// SetOOMKilled sets the OOMKilled flag InspectContainer reports.
func (f *Fake) SetOOMKilled(id string, v bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if c, ok := f.containers[id]; ok {
		c.oomKilled = v
	}
}

// SetStats sets the stats Stats returns for id.
func (f *Fake) SetStats(id string, st ContainerStats) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stats[id] = st
}

// SetExecResult sets the result Exec returns for id.
func (f *Fake) SetExecResult(id string, r ExecResult) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.execRes[id] = r
}

// SetLogs replaces the stored log lines for id.
func (f *Fake) SetLogs(id string, lines []LogLine) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logLines[id] = append([]LogLine(nil), lines...)
}

// AppendLog appends one line and pushes it to open Follow subscribers.
func (f *Fake) AppendLog(id string, line LogLine) {
	f.mu.Lock()
	f.logLines[id] = append(f.logLines[id], line)
	subs := append([]*sub[LogLine](nil), f.logSubs[id]...)
	f.mu.Unlock()
	for _, s := range subs {
		s.send(line)
	}
}

// CloseLogs closes every open Follow log channel for id.
func (f *Fake) CloseLogs(id string) {
	f.mu.Lock()
	subs := append([]*sub[LogLine](nil), f.logSubs[id]...)
	f.logSubs[id] = nil
	f.mu.Unlock()
	for _, s := range subs {
		s.close()
	}
}

// EmitEvent appends a custom event and broadcasts it.
func (f *Fake) EmitEvent(e Event) {
	f.emit(e)
}

// FailOn makes method fail persistently with err.
func (f *Fake) FailOn(method string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failOn[method] = err
}

// FailOnce makes the next call to method fail with err.
func (f *Fake) FailOnce(method string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failOnce[method] = err
}

// FailNth makes the nth call to method fail with err (1-based), for
// rollback tests that need a mid-sequence failure.
func (f *Fake) FailNth(method string, n int, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failNth[method] = failNth{n: n, err: err}
}

// Calls returns the recorded "Method:arg" call log.
func (f *Fake) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// ResetCalls clears the recorded call log (engine tests run several
// creates against one fake).
func (f *Fake) ResetCalls() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = nil
}

// Counts returns the number of live resources of each kind, for
// rollback assertions in engine tests.
func (f *Fake) Counts() (containers, networks, volumes, secrets int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.containers), len(f.networks), len(f.volumes), len(f.secrets)
}

// SecretData returns the plaintext of a secret, for engine tests.
func (f *Fake) SecretData(name string) ([]byte, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.secrets[name]
	return append([]byte(nil), v...), ok
}

// labelsMatch reports whether all filter labels are present with the
// same value in got.
func labelsMatch(got, filter map[string]string) bool {
	for k, v := range filter {
		if got[k] != v {
			return false
		}
	}
	return true
}

func copyLabels(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
