// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver/deployments"
	"github.com/RestlessDev/simple-container-agent/internal/backup/archive"
	"github.com/RestlessDev/simple-container-agent/internal/capacity"
	"github.com/RestlessDev/simple-container-agent/internal/config"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/atrest"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/seal"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/internal/engine"
	"github.com/RestlessDev/simple-container-agent/internal/events"
	"github.com/RestlessDev/simple-container-agent/internal/identity"
	"github.com/RestlessDev/simple-container-agent/internal/ops"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/internal/ports"
	"github.com/RestlessDev/simple-container-agent/internal/register"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
	"github.com/RestlessDev/simple-container-agent/pkg/client"
)

// This file runs the e2e backup/restore/migration scenario
// (TestE2E_BackupRestoreMigration, task 47a scenario 12) in-process: the
// production backup wiring (registerBackup: orchestrator, restorer,
// target store, backupEngineOps) and the real engine and HTTP API, with
// the podman fake backed by real volume directories and an in-memory
// S3 bucket. It exercises every step the VM scenario does through
// pkg/client, so the logic can be proven without the VM.

// flowBucket is a path-style single-bucket S3 stub with ListObjectsV2.
type flowBucket struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func (b *flowBucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/")
	b.mu.Lock()
	defer b.mu.Unlock()
	if rest == "sca-backups" || rest == "sca-backups/" {
		prefix := r.URL.Query().Get("prefix")
		var keys []string
		for k := range b.objects {
			if strings.HasPrefix(k, prefix) {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		var sb strings.Builder
		sb.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult>`)
		for _, k := range keys {
			fmt.Fprintf(&sb, "<Contents><Key>%s</Key><Size>%d</Size></Contents>", k, len(b.objects[k]))
		}
		sb.WriteString(`<IsTruncated>false</IsTruncated></ListBucketResult>`)
		_, _ = w.Write([]byte(sb.String()))
		return
	}
	key := strings.TrimPrefix(rest, "sca-backups/")
	switch r.Method {
	case http.MethodPut:
		body, _ := io.ReadAll(r.Body)
		b.objects[key] = body
	case http.MethodGet:
		obj, ok := b.objects[key]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(obj)
	case http.MethodHead:
		if _, ok := b.objects[key]; !ok {
			w.WriteHeader(http.StatusNotFound)
		}
	case http.MethodDelete:
		delete(b.objects, key)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (b *flowBucket) get(key string) ([]byte, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	v, ok := b.objects[key]
	return append([]byte(nil), v...), ok
}

func (b *flowBucket) keys() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for k := range b.objects {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

type flowQuota struct{}

func (flowQuota) EnsureLayerQuota(ctx context.Context, projectKey, service string, bytes int64) error {
	return nil
}
func (flowQuota) EnsureVolumeQuota(ctx context.Context, depID, key, dir string, bytes int64) error {
	return nil
}
func (flowQuota) Remove(ctx context.Context, projectKey string) error { return nil }
func (flowQuota) Usage(ctx context.Context, projectKey string) (int64, error) {
	return 0, nil
}
func (flowQuota) Supported(ctx context.Context) (bool, string) { return true, "" }
func (flowQuota) Apply(ctx context.Context, depID string, dirs []string, limitBytes int64) error {
	return nil
}
func (flowQuota) Release(ctx context.Context, projectKey string) error { return nil }

type flowFirewall struct{}

func (flowFirewall) Apply(ctx context.Context) error { return nil }

type flowPortProbe struct{}

func (flowPortProbe) Free(proto string, port int) bool { return true }

type flowDisk struct{}

func (flowDisk) FreePercent(ctx context.Context) (float64, error) { return 50, nil }

// flowAgent is the in-process agent: API over TLS plus the fakes.
type flowAgent struct {
	c      *client.Client
	bus    *events.Bus
	eng    *engine.Engine
	pod    *podman.Fake
	encPub []byte
	deps   registerDeps
	backup backupWiring
}

func newFlowAgent(t *testing.T) *flowAgent {
	t.Helper()
	clk := sys.RealClock{}
	st := testutil.TempStoreClock(t, clk)
	pod := podman.NewFake(clk)
	pod.SetVolumeRoot(t.TempDir())
	encPub, encPriv, err := seal.GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	rnd := mrand.New(mrand.NewSource(1))
	opsSvc := &ops.Service{Store: st, Clock: clk, Rand: rand.Reader}
	alloc := ports.New(st, ports.DefaultRange(), cfg.Policy().ReservedPorts, flowPortProbe{}, rnd)
	ledger := capacity.New(st, capacity.Host{MemoryBytes: 8 << 30, CPUs: 4, DiskBytes: 100 << 30, PortsTotal: 20000},
		capacity.Config{
			ReserveMemoryBytes: 512 << 20, ReserveDiskPercent: 10, ReserveCPUMillicores: 1000,
			OvercommitCPU: 4.0, OvercommitMemory: 1.0, OvercommitDisk: 1.0, MaxDeployments: 50,
			DefaultMemoryBytes: 256 << 20, DiskLowPercent: 10, DiskCriticalPercent: 3,
		}, flowDisk{})
	var boxKey [32]byte
	_, _ = rand.Read(boxKey[:])
	log := slog.New(slog.NewTextHandler(flowLogWriter{t}, &slog.HandlerOptions{Level: slog.LevelWarn}))
	eng := engine.New(engine.Deps{
		Store: st, Podman: pod, Ops: opsSvc, Ports: alloc, Cap: ledger,
		Sealer: identitySealer{encPriv: encPriv}, AtRest: atrest.NewBox(boxKey),
		EncPub: encPub, Clock: clk, Rand: rand.Reader, Cfg: cfg,
		Quota: flowQuota{}, Firewall: flowFirewall{}, Log: log,
	})
	t.Cleanup(func() { eng.Shutdown(context.Background()) })

	cert, _ := testutil.GenCert(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	s := apiserver.New(apiserver.Options{
		Cert:   *cert,
		Keys:   sign.NewKeySet(sign.PinnedKey{ID: "k1", Pub: pub, Role: sign.RoleAdmin}),
		Clock:  clk,
		Logger: log,
		Ops:    opsSvc,
	})
	bus := events.NewBus(st, clk)
	t.Cleanup(bus.Close)
	d := registerDeps{
		bus: bus,
		st:  st, ident: &identity.Identity{EncPriv: encPriv, EncPub: encPub},
		reg: register.NewIdentityStore(st), pod: pod, eng: eng, cfg: cfg, clk: clk, log: log, ops: opsSvc,
	}
	wiring := registerBackup(s, d, backupConfig{allowInsecure: true})
	deployments.Register(s, deployments.Deps{
		Engine: eng, Lifecycle: eng,
		State:     deploymentState{st: st, pod: pod, clk: clk},
		Ops:       opsSvc,
		Restore:   wiring.restore,
		Hostnames: hostnameIndex{st: st},
		Features:  featureSource{cfg: cfg},
		Clock:     clk,
		Log:       log,
	})
	srv := httptest.NewUnstartedServer(s.Handler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{*cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	c, err := client.New(client.Options{
		BaseURL: srv.URL, ClientCert: *cert, AgentSPKIPin: "sha256:" + hex.EncodeToString(sum[:]),
		SignKey: priv, KeyID: "k1", Clock: time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &flowAgent{c: c, bus: bus, eng: eng, pod: pod, encPub: encPub, deps: d, backup: wiring}
}

func (a *flowAgent) wait(t *testing.T, op *apitypes.Operation) *apitypes.Operation {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	done, err := a.c.WaitOperation(ctx, op.ID, 20*time.Millisecond)
	if err != nil {
		t.Fatalf("wait %s (%s): %v", op.ID, op.Kind, err)
	}
	return done
}

func (a *flowAgent) volumeDir(t *testing.T, depID, vol string) string {
	t.Helper()
	m, err := a.eng.VolumeMounts(context.Background(), depID)
	if err != nil || m[vol] == "" {
		t.Fatalf("volume %s of %s: %v (mounts %v)", vol, depID, err, m)
	}
	return m[vol]
}

const flowCompose = `services:
  web:
    image: docker.io/library/alpine:3.20
    command: ["sh", "-c", "sleep 3600"]
    ports:
      - "8080"
    volumes:
      - data:/mnt/data
volumes:
  data: {}
`

func flowSealRestoreKey(t *testing.T, encPub []byte, dk archive.DataKey, depID string) apitypes.SealedValue {
	t.Helper()
	plain, _ := json.Marshal(map[string]string{
		"kid":      "e2e-client",
		"data_key": base64.StdEncoding.EncodeToString(dk[:]), // padded: the guide just says base64
	})
	sv, err := seal.Seal(encPub, plain, seal.AADRestoreKey(depID), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return sv
}

func TestBackupRestoreFlow_InProcess(t *testing.T) {
	a := newFlowAgent(t)
	ctx := context.Background()
	bucket := &flowBucket{objects: map[string][]byte{}}
	s3srv := httptest.NewServer(bucket)
	t.Cleanup(s3srv.Close)

	// 1. Stateful source deployment with a marker in its volume (the
	// e2e's post_deploy hook writes it; the fake does not run scripts,
	// so the test writes it directly) plus a nested file.
	srcID := "flow-src"
	once := "once"
	timeout := 60
	op, err := a.c.CreateDeployment(ctx, apitypes.DeploymentRequest{
		DeploymentID: srcID, Compose: flowCompose,
		Volumes: map[string]apitypes.VolumeOverlay{"data": {}},
		PostDeploy: []apitypes.PostDeployStep{{Service: "web", Script: "true", TimeoutS: &timeout,
			OnFailure: "fail_deployment", Run: once}},
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if op = a.wait(t, op); op.State != apitypes.OpSucceeded {
		t.Fatalf("create op = %s (%+v)", op.State, op.Error)
	}
	srcDir := a.volumeDir(t, srcID, "data")
	if err := os.WriteFile(filepath.Join(srcDir, "marker"), []byte("payload-123\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir, "nested", "deeper"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "nested", "deeper", "f.bin"), []byte(strings.Repeat("x", 3<<20)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(srcDir, 0o751); err != nil {
		t.Fatal(err)
	}

	// 2. Target with sealed credentials.
	targetName := "e2e-s3"
	creds, _ := json.Marshal(map[string]string{"access_key_id": "ak", "secret_access_key": "sk"})
	sealedCreds, err := seal.Seal(a.encPub, creds, seal.AADBackupTarget(targetName), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ps := true
	if err := a.c.PutBackupTargets(ctx, apitypes.BackupTargetsRequest{Targets: map[string]apitypes.BackupTarget{
		targetName: {Endpoint: s3srv.URL, Region: "us-east-1", Bucket: "sca-backups", Prefix: "shipit",
			PathStyle: &ps, SealedCredentials: &sealedCreds},
	}}); err != nil {
		t.Fatalf("put target: %v", err)
	}

	// 3. Backup, consistency stop, with the client as a recipient (pub in
	// padded standard base64).
	recPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	op, err = a.c.CreateBackup(ctx, srcID, apitypes.BackupRequest{
		Target: targetName, Consistency: "stop",
		Recipients: []apitypes.Recipient{{KID: "e2e-client", Pub: base64.StdEncoding.EncodeToString(recPriv.PublicKey().Bytes())}},
	})
	if err != nil {
		t.Fatalf("create backup: %v", err)
	}
	if op = a.wait(t, op); op.State != apitypes.OpSucceeded {
		t.Fatalf("backup op = %s (%+v)", op.State, op.Error)
	}
	var bk apitypes.BackupResult
	if err := json.Unmarshal(op.Result, &bk); err != nil || bk.BackupID == "" {
		t.Fatalf("backup result %s: %v", op.Result, err)
	}
	if !bk.Restarted {
		t.Fatal("a running stack must be restarted after a stop-mode backup")
	}
	if sd, err := a.c.GetDeployment(ctx, srcID); err != nil || sd.State != apitypes.StateRunning {
		t.Fatalf("source after backup: %v (err %v), want running", sd, err)
	}
	base := "shipit/" + srcID + "/" + bk.BackupID
	for _, k := range bucket.keys() {
		if !strings.HasPrefix(k, base+"/") {
			t.Fatalf("object outside the backup's prefix: %q", k)
		}
	}
	if _, ok := bucket.get(base + "/volumes/data.tar.zst.enc.000"); !ok {
		t.Fatalf("no guide-layout volume part; keys %v", bucket.keys())
	}

	// 4. Discovery (both the target-wide and the deployment listing).
	disc, err := a.c.DiscoverBackups(ctx, targetName, "shipit")
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if len(disc) != 1 || disc[0].BackupID != bk.BackupID || disc[0].DeploymentID != srcID || disc[0].Target != targetName || disc[0].Bytes != bk.Bytes {
		t.Fatalf("discover = %+v, want the backup (bytes %d)", disc, bk.Bytes)
	}
	listed, err := a.c.ListBackups(ctx, srcID)
	if err != nil || len(listed) != 1 || listed[0].BackupID != bk.BackupID {
		t.Fatalf("deployment listing = %+v (err %v)", listed, err)
	}

	// 5. Unwrap the data key as the recipient; restore as a NEW
	// deployment (start omitted: defaults to true).
	raw, _ := bucket.get(base + "/manifest.json")
	var m apitypes.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	var wrapped *seal.WrappedKey
	for _, r := range m.Recipients {
		if r.KID == "e2e-client" {
			wrapped = &seal.WrappedKey{Enc: r.Enc, CT: r.CT}
		}
	}
	if wrapped == nil {
		t.Fatalf("no e2e-client recipient in %+v", m.Recipients)
	}
	var priv32 [32]byte
	copy(priv32[:], recPriv.Bytes())
	dk, err := archive.UnwrapDataKey(*wrapped, priv32, srcID, bk.BackupID)
	if err != nil {
		t.Fatalf("unwrap: %v", err)
	}
	newID := "flow-new"
	op, err = a.c.CreateDeployment(ctx, apitypes.DeploymentRequest{
		DeploymentID: newID,
		RestoreFrom: &apitypes.RestoreFrom{Target: targetName, BackupID: bk.BackupID,
			SourceDeploymentID: srcID, SealedKey: flowSealRestoreKey(t, a.encPub, dk, newID)},
		Overrides: &apitypes.RestoreOverrides{Env: map[string]string{"RESTORED": "1"}},
	})
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if op = a.wait(t, op); op.State != apitypes.OpSucceeded {
		t.Fatalf("restore op = %s (%+v)", op.State, op.Error)
	}
	rd, err := a.c.GetDeployment(ctx, newID)
	if err != nil {
		t.Fatalf("get restored: %v", err)
	}
	if rd.State != apitypes.StateRunning {
		t.Fatalf("restored state = %s, want running (start defaults to true)", rd.State)
	}

	// 6. Data intact, the volume dir kept its mode, staging cleaned up,
	// fresh ports.
	newDir := a.volumeDir(t, newID, "data")
	if b, err := os.ReadFile(filepath.Join(newDir, "marker")); err != nil || string(b) != "payload-123\n" {
		t.Fatalf("restored marker = %q (err %v)", b, err)
	}
	if b, err := os.ReadFile(filepath.Join(newDir, "nested", "deeper", "f.bin")); err != nil || len(b) != 3<<20 {
		t.Fatalf("restored nested file: %d bytes (err %v)", len(b), err)
	}
	if fi, err := os.Stat(filepath.Join(newDir, "marker")); err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("restored file mode = %v (err %v), want 0640", fi.Mode().Perm(), err)
	}
	if ents, _ := os.ReadDir(newDir); len(ents) != 2 {
		t.Fatalf("restored volume entries = %v, want marker+nested only (no staging leftovers)", ents)
	}
	if ents, _ := os.ReadDir(filepath.Dir(newDir)); len(ents) != 1 {
		t.Fatalf("volume dir has extra entries %v (staging/aside leaked)", ents)
	}
	sd, _ := a.c.GetDeployment(ctx, srcID)
	sp, np := firstHostPort(sd), firstHostPort(rd)
	if sp == 0 || np == 0 || sp == np {
		t.Fatalf("ports: source %d restored %d, want two distinct allocations", sp, np)
	}

	// 7. Verify succeeds (key sealed for the source deployment id).
	vkey := flowSealRestoreKey(t, a.encPub, dk, srcID)
	op, err = a.c.VerifyBackup(ctx, srcID, apitypes.VerifyBackupRequest{Target: targetName, BackupID: bk.BackupID, SealedKey: vkey})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if op = a.wait(t, op); op.State != apitypes.OpSucceeded {
		t.Fatalf("verify op = %s (%+v)", op.State, op.Error)
	}

	// 8. A corrupted volume part fails verification with the canonical
	// code.
	bucket.mu.Lock()
	part := bucket.objects[base+"/volumes/data.tar.zst.enc.000"]
	part[len(part)-1] ^= 0xff
	bucket.mu.Unlock()
	op, err = a.c.VerifyBackup(ctx, srcID, apitypes.VerifyBackupRequest{Target: targetName, BackupID: bk.BackupID, SealedKey: vkey})
	if err != nil {
		t.Fatalf("verify (corrupt): %v", err)
	}
	if op = a.wait(t, op); op.State != apitypes.OpFailed || op.Error == nil || op.Error.Code != "backup_verification_failed" {
		t.Fatalf("corrupt verify = %s (%+v), want failed backup_verification_failed", op.State, op.Error)
	}

	// ...and a restore from it fails the same way, leaving nothing behind.
	badID := "flow-bad"
	op, err = a.c.CreateDeployment(ctx, apitypes.DeploymentRequest{
		DeploymentID: badID,
		RestoreFrom: &apitypes.RestoreFrom{Target: targetName, BackupID: bk.BackupID,
			SourceDeploymentID: srcID, SealedKey: flowSealRestoreKey(t, a.encPub, dk, badID)},
	})
	if err != nil {
		t.Fatalf("restore (corrupt): %v", err)
	}
	if op = a.wait(t, op); op.State != apitypes.OpFailed || op.Error == nil || op.Error.Code != "backup_verification_failed" {
		t.Fatalf("corrupt restore = %s (%+v)", op.State, op.Error)
	}
	if _, err := a.c.GetDeployment(ctx, badID); !client.IsAPIError(err, "not_found") {
		t.Fatalf("GET after failed restore: %v, want 404 not_found (nothing left behind)", err)
	}

	// 9. Deleting the source leaves the restored deployment's data.
	op, err = a.c.DeleteDeployment(ctx, srcID, client.WithPurgeVolumes(true))
	if err != nil {
		t.Fatalf("delete source: %v", err)
	}
	if op = a.wait(t, op); op.State != apitypes.OpSucceeded {
		t.Fatalf("delete op = %s (%+v)", op.State, op.Error)
	}
	if b, err := os.ReadFile(filepath.Join(newDir, "marker")); err != nil || string(b) != "payload-123\n" {
		t.Fatalf("marker after source delete = %q (err %v)", b, err)
	}

	// 10. The backup produced a backup.completed event.
	evs, err := a.bus.Since(ctx, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	completed := false
	for _, e := range evs {
		if e.Type == apitypes.EventBackupCompleted && e.DeploymentID == srcID {
			completed = true
		}
	}
	if !completed {
		t.Fatalf("no backup.completed event for %s in %d events", srcID, len(evs))
	}

	// 11. Delete the backup (guide §16.5 form): manifest first, every
	// object gone, discovery empty, a second delete is not_found.
	del := func() *apitypes.Operation {
		op, err := a.c.DeleteBackup(ctx, targetName, srcID, bk.BackupID)
		if err != nil {
			t.Fatalf("delete backup: %v", err)
		}
		return a.wait(t, op)
	}
	if op = del(); op.State != apitypes.OpSucceeded {
		t.Fatalf("backup delete = %s (%+v)", op.State, op.Error)
	}
	if keys := bucket.keys(); len(keys) != 0 {
		t.Fatalf("objects left after delete: %v", keys)
	}
	if left, _ := a.c.DiscoverBackups(ctx, targetName, ""); len(left) != 0 {
		t.Fatalf("discovery after delete = %+v", left)
	}
	if op = del(); op.State != apitypes.OpFailed || op.Error == nil || op.Error.Code != "not_found" {
		t.Fatalf("second delete = %s (%+v), want failed not_found", op.State, op.Error)
	}
}

func firstHostPort(d *apitypes.Deployment) int {
	if d == nil {
		return 0
	}
	for _, p := range d.Ports {
		if p.HostPort != 0 {
			return p.HostPort
		}
	}
	return 0
}

// flowLogWriter routes agent logs (warnings and errors) to the test log.
type flowLogWriter struct{ t *testing.T }

func (w flowLogWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimSpace(string(p)))
	return len(p), nil
}
