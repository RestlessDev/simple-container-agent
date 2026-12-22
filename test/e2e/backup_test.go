// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/backup/archive"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/seal"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
	"github.com/RestlessDev/simple-container-agent/pkg/client"
)

// s3Stub is a minimal path-style S3 server for one bucket, with
// ListObjectsV2 for backup discovery. It runs on 0.0.0.0 so the VM's
// agent can PUT/GET against it (the agent allows plain-HTTP endpoints
// only with SCA_BACKUP_ALLOW_INSECURE=1, which the drop-in sets).
type s3Stub struct {
	mu      sync.Mutex
	objects map[string][]byte
	url     string
}

func newS3Stub(t *testing.T) *s3Stub {
	t.Helper()
	st := &s3Stub{objects: map[string][]byte{}}
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(st.serve)}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	st.url = fmt.Sprintf("http://%s:%d", env.HostIP, ln.Addr().(*net.TCPAddr).Port)
	return st
}

func (s *s3Stub) serve(w http.ResponseWriter, r *http.Request) {
	// Path-style: /<bucket>/<key...>. Bucket "sca-backups".
	rest := strings.TrimPrefix(r.URL.Path, "/")
	if rest == "sca-backups" {
		s.serveList(w, r)
		return
	}
	key := strings.TrimPrefix(rest, "sca-backups/")
	s.mu.Lock()
	defer s.mu.Unlock()
	switch r.Method {
	case http.MethodPut:
		b, _ := io.ReadAll(r.Body)
		s.objects[key] = b
		w.WriteHeader(http.StatusOK)
	case http.MethodGet:
		obj, ok := s.objects[key]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(obj)
	case http.MethodHead:
		if _, ok := s.objects[key]; !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	case http.MethodDelete:
		delete(s.objects, key)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *s3Stub) serveList(w http.ResponseWriter, r *http.Request) {
	prefix := r.URL.Query().Get("prefix")
	s.mu.Lock()
	defer s.mu.Unlock()
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">`)
	for k, v := range s.objects {
		if strings.HasPrefix(k, prefix) {
			fmt.Fprintf(&sb, "<Contents><Key>%s</Key><Size>%d</Size><LastModified>2026-01-01T00:00:00Z</LastModified></Contents>", k, len(v))
		}
	}
	sb.WriteString(`</ListBucketResult>`)
	_, _ = w.Write([]byte(sb.String()))
}

func (s *s3Stub) corruptFirstPart(t *testing.T, prefix string) bool {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	// Corrupt a part of the data volume stream under the prefix (guide
	// §16.2 layout: <prefix>/volumes/<name>.tar.zst.enc.NNN).
	for k, v := range s.objects {
		if strings.HasPrefix(k, prefix) && strings.Contains(k, "/volumes/") && strings.Contains(k, ".tar.zst.enc.") {
			v[len(v)-1] ^= 0xff
			s.objects[k] = v
			return true
		}
	}
	return false
}

func (s *s3Stub) get(t *testing.T, key string) []byte {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	out, ok := s.objects[key]
	if !ok {
		t.Fatalf("no object %q (have %v)", key, s.objectKeys())
	}
	return out
}

func (s *s3Stub) objectKeys() []string {
	var out []string
	for k := range s.objects {
		out = append(out, k)
	}
	return out
}

// backupEnvDropIn lets the agent's S3 client talk to the plain-HTTP test
// endpoint (SCA_BACKUP_ALLOW_INSECURE=1) and restarts it.
func backupEnvDropIn(t *testing.T) {
	t.Helper()
	drop := "/etc/systemd/system/scagent.service.d/10-e2e-backup.conf"
	cmd := fmt.Sprintf(`sudo mkdir -p /etc/systemd/system/scagent.service.d && echo '[Service]%sEnvironment=SCA_BACKUP_ALLOW_INSECURE=1%s' | sudo tee %s >/dev/null && sudo systemctl daemon-reload && sudo systemctl restart scagent`,
		"\n", "\n", drop)
	if _, err := ssh(t, cmd); err != nil {
		t.Fatalf("install backup env drop-in: %v", err)
	}
	t.Cleanup(func() {
		_, _ = sshAllowFail(t, "sudo rm -f "+drop+" && sudo systemctl daemon-reload && sudo systemctl restart scagent")
	})
	waitAgentUp(t, cFor(t))
}

// statefulCompose is a writer deployment with a data volume that records
// a unique marker at create time.
func statefulCompose() string {
	return `services:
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
}

func deployStateful(t *testing.T, c *client.Client, marker string) string {
	t.Helper()
	id := "e2e-bk-" + randSuffix()
	t.Cleanup(func() { _, _ = c.DeleteDeployment(context.Background(), id, client.WithPurgeVolumes(true)) })
	seventy := 60
	once := "once"
	req := apitypes.DeploymentRequest{
		DeploymentID: id,
		Compose:      statefulCompose(),
		Volumes:      map[string]apitypes.VolumeOverlay{"data": {}},
		PostDeploy: []apitypes.PostDeployStep{
			{Service: "web",
				// Idempotent: a restored deployment is a new deployment
				// id, so its run:once hook runs again on first start
				// (guide §11.1 run policy); it must not touch the
				// restored data.
				Script:   fmt.Sprintf(`sh -c '[ -s /mnt/data/marker ] || echo %s > /mnt/data/marker'`, marker),
				TimeoutS: &seventy, OnFailure: "fail_deployment", Run: once},
		},
	}
	op, err := c.CreateDeployment(context.Background(), req)
	if err != nil {
		t.Fatalf("create stateful: %v", err)
	}
	op = waitOp(t, c, op.ID)
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("create stateful op = %q (error %v)", op.State, op.Error)
	}
	return id
}

func volumeMarker(t *testing.T, depID string) string {
	t.Helper()
	var out string
	waitFor(t, 30*time.Second, func() bool {
		got, err := sshAllowFail(t,
			fmt.Sprintf("sudo podman run --rm -v scagent-%s-data:/mnt/data:ro alpine:3.20 cat /mnt/data/marker 2>/dev/null", depID))
		if err != nil {
			return false
		}
		out = strings.TrimSpace(got)
		return out != ""
	})
	return out
}

// task 47a scenario 12: backup (consistency stop) to an S3-compatible
// host endpoint, discovery, restore as a new deployment with a fresh
// port, verify, then a corrupted part fails verification.
func TestE2E_BackupRestoreMigration(t *testing.T) {
	requireVM(t)
	if env.HostIP == "" {
		t.Skip("no host IP for the VM to reach (SCA_E2E_HOST_IP unset)")
	}
	if !hasLevel(3) {
		t.Skip("SCA_SMOKE_LEVEL < 3: backup/restore is a level-3 scenario")
	}
	registerAgent(t)
	c := newClient(t, env.AgentURL())
	waitAgentUp(t, c)

	stub := newS3Stub(t)
	backupEnvDropIn(t)
	c = cFor(t)

	// 1. A stateful source deployment with a known marker in its volume.
	srcMarker := "payload-" + randSuffix()
	srcID := deployStateful(t, c, srcMarker)
	if got := volumeMarker(t, srcID); got != srcMarker {
		t.Fatalf("source volume marker = %q, want %q", got, srcMarker)
	}
	// Links that only resolve inside the container are normal content.
	const links = "/bin/busybox ../../etc/hostname"
	if out, rc := gapExec(t, srcID, "web", "0", "ln -s /bin/busybox /mnt/data/abs && ln -s ../../etc/hostname /mnt/data/rel"); rc != 0 {
		t.Fatalf("create symlinks: exit %d: %s", rc, out)
	}

	// 2. The agent's encryption public key seals the target credentials
	// and the restore key (task 44/45).
	info, err := c.AgentInfo(context.Background())
	if err != nil {
		t.Fatalf("agent info: %v", err)
	}
	encPub, err := base64.StdEncoding.DecodeString(info.PublicKeys.Enc)
	if err != nil {
		t.Fatalf("decoding agent enc key: %v", err)
	}

	// Recipient for the backup data key (X25519, like the restore engine
	// uses): the e2e client keeps the private half.
	recPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	recPub := recPriv.PublicKey().Bytes()
	creds, _ := json.Marshal(backupCredentials{AccessKeyID: "e2e-access", SecretAccessKey: "e2e-very-secret"})
	targetName := "e2e-s3"
	sealedCreds, err := seal.Seal(encPub, creds, seal.AADBackupTarget(targetName), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ps := true
	if err := c.PutBackupTargets(context.Background(), apitypes.BackupTargetsRequest{
		Targets: map[string]apitypes.BackupTarget{
			targetName: {
				Endpoint:          stub.url,
				Region:            "us-east-1",
				Bucket:            "sca-backups",
				Prefix:            "shipit",
				PathStyle:         &ps,
				SealedCredentials: &sealedCreds,
			},
		},
	}); err != nil {
		t.Fatalf("put backup target: %v", err)
	}

	// 3. Backup with consistency:stop. The e2e client is named as a
	// recipient so it can unwrap the data key for the restore/verify.
	op, err := c.CreateBackup(context.Background(), srcID, apitypes.BackupRequest{
		Target: targetName, Consistency: "stop",
		Recipients: []apitypes.Recipient{{KID: "e2e-client", Pub: base64.RawStdEncoding.EncodeToString(recPub)}},
	})
	if err != nil {
		t.Fatalf("create backup: %v", err)
	}
	op = waitOp(t, c, op.ID)
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("backup op = %q (error %v)", op.State, op.Error)
	}
	var bkRes struct {
		BackupID string `json:"backup_id"`
	}
	if err := json.Unmarshal(op.Result, &bkRes); err != nil || bkRes.BackupID == "" {
		t.Fatalf("backup result = %s (err %v), want backup_id", op.Result, err)
	}

	// 4. Discovery via the API.
	discovered, err := c.DiscoverBackups(context.Background(), targetName, "shipit")
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	found := false
	for _, b := range discovered {
		if b.DeploymentID == srcID && b.BackupID == bkRes.BackupID && b.Target == targetName {
			found = true
		}
	}
	if !found {
		t.Fatalf("discovery did not return the fresh backup (got %+v)", discovered)
	}

	// 5. Unwrap the data key from the manifest (the e2e client is the
	// recipient) and re-seal it for restoring as a NEW deployment.
	base := "shipit/" + srcID + "/" + bkRes.BackupID
	manifest := stub.get(t, base+"/manifest.json")
	var m apitypes.Manifest
	if err := json.Unmarshal(manifest, &m); err != nil {
		t.Fatalf("manifest: %v", err)
	}
	var wrapped *seal.WrappedKey
	for _, rec := range m.Recipients {
		if rec.KID == "e2e-client" {
			wrapped = &seal.WrappedKey{Enc: rec.Enc, CT: rec.CT}
		}
	}
	if wrapped == nil {
		t.Fatalf("manifest has no e2e-client recipient: %+v", m.Recipients)
	}
	var priv32 [32]byte
	copy(priv32[:], recPriv.Bytes())
	dk, err := archive.UnwrapDataKey(*wrapped, priv32, srcID, bkRes.BackupID)
	if err != nil {
		t.Fatalf("unwrap data key: %v", err)
	}

	newID := "e2e-bk-" + randSuffix()
	t.Cleanup(func() { _, _ = c.DeleteDeployment(context.Background(), newID, client.WithPurgeVolumes(true)) })
	restoreKey := sealRestoreKey(t, encPub, "e2e-client", dk, newID)
	rop, err := c.CreateDeployment(context.Background(), apitypes.DeploymentRequest{
		DeploymentID: newID,
		RestoreFrom: &apitypes.RestoreFrom{
			Target:             targetName,
			BackupID:           bkRes.BackupID,
			SourceDeploymentID: srcID,
			SealedKey:          restoreKey,
		},
	})
	if err != nil {
		t.Fatalf("restore create: %v", err)
	}
	rop = waitOp(t, c, rop.ID)
	if rop.State != apitypes.OpSucceeded {
		t.Fatalf("restore op = %q (error %v)", rop.State, rop.Error)
	}
	rd, err := c.GetDeployment(context.Background(), newID)
	if err != nil {
		t.Fatalf("get restored: %v", err)
	}
	if rd.State != apitypes.StateRunning {
		t.Fatalf("restored deployment state = %s, want running", rd.State)
	}

	// 6. Restored data is intact, and the restored deployment is on a
	// different published port than the source.
	if got := volumeMarker(t, newID); got != srcMarker {
		t.Fatalf("restored marker = %q, want %q", got, srcMarker)
	}
	out, rc := gapExec(t, newID, "web", "0", `echo $(readlink /mnt/data/abs) $(readlink /mnt/data/rel); stat -c %u /mnt/data/abs /mnt/data/rel; cat /mnt/data/rel >/dev/null`)
	if want := links + "\n0\n0"; rc != 0 || strings.ReplaceAll(out, "\r", "") != want {
		t.Fatalf("restored symlinks (targets, then owner uids) = %q (exit %d), want %q", out, rc, want)
	}
	// Ownership: the restored files are shifted into the new
	// deployment's id-map slot, and the volume root keeps the skeleton's
	// owner — so the marker (written by container root) and the volume
	// root have the same host owner, and the restored container can
	// write its own volume.
	own, err := ssh(t, fmt.Sprintf(`sudo sh -c 'd=$(podman volume inspect -f "{{.Mountpoint}}" scagent-%s-data) && stat -c %%u "$d" "$d/marker"'`, newID))
	if err != nil {
		t.Fatalf("stat restored volume: %v", err)
	}
	if f := strings.Fields(own); len(f) != 2 || f[0] != f[1] {
		t.Fatalf("restored ownership (volume root, marker) = %q, want equal uids", own)
	}
	sd, err := c.GetDeployment(context.Background(), srcID)
	if err != nil {
		t.Fatalf("get source: %v", err)
	}
	srcPort := deploymentPublishedPort(t, sd)
	newPort := deploymentPublishedPort(t, rd)
	if srcPort == 0 || newPort == 0 || newPort == srcPort {
		t.Fatalf("restored deployment reused the source port %d (fresh ports required)", srcPort)
	}
	t.Logf("source port %d → restored port %d", srcPort, newPort)

	// 7. Verify the backup (whole archive, MAC + every part).
	vkey := sealRestoreKey(t, encPub, "e2e-client", dk, srcID)
	vop, err := c.VerifyBackup(context.Background(), srcID, apitypes.VerifyBackupRequest{
		Target: targetName, BackupID: bkRes.BackupID, SealedKey: vkey,
	})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	vop = waitOp(t, c, vop.ID)
	if vop.State != apitypes.OpSucceeded {
		t.Fatalf("verify op = %q (error %v)", vop.State, vop.Error)
	}

	// 8. Corrupt one part of the data volume stream: verification must
	// fail with backup_verification_failed.
	if !stub.corruptFirstPart(t, base) {
		t.Fatal("no data-volume part found to corrupt")
	}
	cop, err := c.VerifyBackup(context.Background(), srcID, apitypes.VerifyBackupRequest{
		Target: targetName, BackupID: bkRes.BackupID, SealedKey: vkey,
	})
	if err != nil {
		t.Fatalf("verify (corrupted): %v", err)
	}
	cop = waitOp(t, c, cop.ID)
	if cop.State != apitypes.OpFailed {
		t.Fatalf("corrupted verify = %q, want failed", cop.State)
	}
	if cop.Error == nil || cop.Error.Code != "backup_verification_failed" {
		t.Fatalf("corrupted verify error = %+v, want backup_verification_failed", cop.Error)
	}

	// 9. Delete the source deployment (purged for cleanliness by the
	// cleanup hook) — the restored one keeps serving.
	if _, err := c.DeleteDeployment(context.Background(), srcID, client.WithPurgeVolumes(true)); err != nil {
		t.Fatalf("delete source: %v", err)
	}
	if got := volumeMarker(t, newID); got != srcMarker {
		t.Fatalf("marker lost after source deletion: %q", got)
	}
}

type backupCredentials struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
}

// sealRestoreKey re-wraps the data key for the agent
// ({"kid","data_key"} sealed with AAD <deployment>|restore_key).
func sealRestoreKey(t *testing.T, encPub []byte, kid string, dk archive.DataKey, depID string) apitypes.SealedValue {
	t.Helper()
	plain, _ := json.Marshal(map[string]string{
		"kid":      kid,
		"data_key": base64.RawStdEncoding.EncodeToString(dk[:]),
	})
	sv, err := seal.Seal(encPub, plain, seal.AADRestoreKey(depID), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return sv
}

// deploymentPublishedPort extracts the deployment's first published host
// port (0 when the deployment has none).
func deploymentPublishedPort(t *testing.T, d *apitypes.Deployment) int {
	t.Helper()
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
