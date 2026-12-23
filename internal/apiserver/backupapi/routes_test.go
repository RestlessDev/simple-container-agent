// SPDX-License-Identifier: Apache-2.0

package backupapi

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/internal/backup"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

type alwaysReady struct{}

func (alwaysReady) Ready() (bool, string) { return true, "" }

// failingTargets is a target store whose reads after Get and writes fail.
type failingTargets struct{ fakeTargets }

func (failingTargets) All(context.Context) ([]backup.Target, error) {
	return nil, errors.New("database closed")
}

func (failingTargets) Put(context.Context, string, backup.Target, apitypes.SealedValue) error {
	return errors.New("database closed")
}

func (failingTargets) Credentials(context.Context, string) (backup.Credentials, error) {
	return backup.Credentials{}, errors.New("database closed")
}

// badBucket is a target store with one target that S3 cannot be asked about.
type badBucket struct {
	fakeTargets
	endpoint string
}

func (b *badBucket) Get(context.Context, string) (backup.Target, error) {
	return backup.Target{Name: "b2", Endpoint: b.endpoint, Bucket: "bkt", PathStyle: true}, nil
}

// caller sends signed requests to a server with the backup routes.
func caller(t *testing.T, d Deps) func(role, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	privs := map[string]ed25519.PrivateKey{}
	var pinned []sign.PinnedKey
	for id, role := range map[string]sign.Role{"admin": sign.RoleAdmin, "read-only": sign.RoleReadOnly} {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		privs[id] = priv
		pinned = append(pinned, sign.PinnedKey{ID: id, Pub: pub, Role: role})
	}
	cert, _ := testutil.GenCert(t)
	s := apiserver.New(apiserver.Options{
		Ready: alwaysReady{}, Cert: *cert, Keys: sign.NewKeySet(pinned...), Clock: clk,
		Rnd: testutil.SeededRand(1), Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	Register(s, d)
	n := 0
	return func(role, method, path, body string) *httptest.ResponseRecorder {
		n++
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.RequestURI = ""
		sign.Sign(privs[role], role, req, []byte(body), clk.Now(), fmt.Sprintf("n%015d", n))
		rr := httptest.NewRecorder()
		s.Handler().ServeHTTP(rr, req)
		return rr
	}
}

const backupID = "2026-09-20T03-00-00Z"

var (
	verifyBody = `{"target":"b2","backup_id":"` + backupID + `"}`
	oneTarget  = `{"targets":{"b2":{"endpoint":"https://s3","bucket":"bkt"}}}`
)

func TestRoutes_Refusals(t *testing.T) {
	okBackup := &fakeBackup{res: &backup.BackupResult{}}
	base := func() Deps {
		return Deps{
			Backup: okBackup, Ops: &fakeOps{}, State: &fakeState{}, Targets: &fakeTargets{},
			Verifier: &fakeVerifier{res: &backup.VerifyResult{}}, Deleter: &fakeDeleter{}, Open: openOK,
		}
	}
	opened := func(plain string) func(apitypes.SealedValue, []byte) ([]byte, error) {
		return func(apitypes.SealedValue, []byte) ([]byte, error) { return []byte(plain), nil }
	}
	opsDown := func(d *Deps) { d.Ops = &fakeOps{err: errors.New("database closed")} }
	targetsDown := func(d *Deps) { d.Targets = &failingTargets{} }
	noTarget := func(d *Deps) { d.Targets = &fakeTargets{err: errors.New("none")} }
	const dep = "/v1/deployments/app-1/backups"
	for _, c := range []struct {
		name               string
		method, path, body string
		change             func(*Deps)
		want               int
	}{
		{"create: bad id", "POST", "/v1/deployments/BAD_ID/backups", `{}`, nil, 400},
		{"create: not JSON", "POST", dep, `[`, nil, 400},
		{"create: no operation", "POST", dep, `{"target":"b2"}`, opsDown, 500},
		{"verify: bad id", "POST", "/v1/deployments/BAD_ID/backups/verify", `{}`, nil, 400},
		{"verify: not JSON", "POST", dep + "/verify", `[`, nil, 400},
		{"verify: unknown target", "POST", dep + "/verify", verifyBody, noTarget, 404},
		{"verify: key does not open", "POST", dep + "/verify", verifyBody, func(d *Deps) {
			d.Open = func(apitypes.SealedValue, []byte) ([]byte, error) { return nil, errors.New("wrong key") }
		}, 422},
		{"verify: key is not JSON", "POST", dep + "/verify", verifyBody, func(d *Deps) { d.Open = opened("[") }, 422},
		{"verify: key is too short", "POST", dep + "/verify", verifyBody, func(d *Deps) { d.Open = opened(`{"data_key":"AAAA"}`) }, 422},
		{"verify: no operation", "POST", dep + "/verify", verifyBody, opsDown, 500},
		{"list: bad id", "GET", "/v1/deployments/BAD_ID/backups", "", nil, 400},
		{"list: unknown target", "GET", dep + "?target=b2", "", noTarget, 404},
		{"list: no targets", "GET", dep, "", targetsDown, 500},
		{"list: no credentials", "GET", dep + "?target=b2", "", targetsDown, 500},
		{"discover: no credentials", "GET", "/v1/backups?target=b2", "", targetsDown, 500},
		{"discover: bad endpoint", "GET", "/v1/backups?target=b2", "", func(d *Deps) { d.Targets = &badBucket{endpoint: "http://plain"} }, 500},
		{"discover: no answer", "GET", "/v1/backups?target=b2", "", func(d *Deps) { d.Targets = &badBucket{endpoint: "https://127.0.0.1:1"} }, 500},
		{"delete: bad id", "DELETE", "/v1/deployments/BAD_ID/backups/" + backupID + "?target=b2", "", nil, 400},
		{"delete: unknown target", "DELETE", dep + "/" + backupID + "?target=b2", "", noTarget, 404},
		{"delete: not available", "DELETE", dep + "/" + backupID + "?target=b2", "", func(d *Deps) { d.Deleter = nil }, 503},
		{"delete: no operation", "DELETE", dep + "/" + backupID + "?target=b2", "", opsDown, 500},
		{"put targets: not JSON", "PUT", "/v1/agent/backup-targets", `[`, nil, 400},
		{"put targets: none", "PUT", "/v1/agent/backup-targets", `{"targets":{}}`, nil, 400},
		{"put targets: no name", "PUT", "/v1/agent/backup-targets", `{"targets":{"":{"endpoint":"https://s3","bucket":"b"}}}`, nil, 400},
		{"put targets: no bucket", "PUT", "/v1/agent/backup-targets", `{"targets":{"b2":{"endpoint":"https://s3"}}}`, nil, 400},
		{"put targets: not saved", "PUT", "/v1/agent/backup-targets", oneTarget, targetsDown, 500},
		{"list targets: not read", "GET", "/v1/agent/backup-targets", "", targetsDown, 500},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := base()
			if c.change != nil {
				c.change(&d)
			}
			if rr := caller(t, d)("admin", c.method, c.path, c.body); rr.Code != c.want {
				t.Errorf("status = %d, want %d: %s", rr.Code, c.want, rr.Body)
			}
		})
	}
}

// A read-only key can look at backups and targets but change nothing.
func TestRoutes_ReadOnlyKey(t *testing.T) {
	call := caller(t, Deps{Targets: &fakeTargets{}, Ops: &fakeOps{}, Backup: &fakeBackup{}, Deleter: &fakeDeleter{}})
	for _, c := range [][3]string{
		{"POST", "/v1/deployments/app-1/backups", `{"target":"b2"}`},
		{"POST", "/v1/deployments/app-1/backups/verify", verifyBody},
		{"DELETE", "/v1/deployments/app-1/backups/" + backupID + "?target=b2", ""},
		{"DELETE", "/v1/backups/" + backupID + "?target=b2&deployment_id=app-1", ""},
		{"PUT", "/v1/agent/backup-targets", oneTarget},
	} {
		if rr := call("read-only", c[0], c[1], c[2]); rr.Code != http.StatusForbidden {
			t.Errorf("%s %s = %d, want 403", c[0], c[1], rr.Code)
		}
	}
	if rr := call("read-only", "GET", "/v1/agent/backup-targets", ""); rr.Code != http.StatusOK {
		t.Errorf("reading the targets = %d", rr.Code)
	}
}

// resultOps records how operations end.
type resultOps struct {
	fakeOps
	mu   sync.Mutex
	ends []any
}

func (o *resultOps) Succeed(_ context.Context, _ string, result any) error { return o.end(result) }
func (o *resultOps) Fail(_ context.Context, _ string, err error) error     { return o.end(err) }

func (o *resultOps) end(v any) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.ends = append(o.ends, v)
	return nil
}

// wait returns how the only operation ended.
func (o *resultOps) wait(t *testing.T) any {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		o.mu.Lock()
		n := len(o.ends)
		o.mu.Unlock()
		if n > 0 {
			return o.ends[0]
		}
	}
	t.Fatal("the operation did not end")
	return nil
}

// Work that fails after the 202 fails the operation; hook warnings of a
// successful backup are part of its result.
func TestRoutes_OperationResults(t *testing.T) {
	broken := errors.New("bucket gone")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, c := range []struct {
		name, method, path, body string
		d                        Deps
		want                     string
	}{
		{"backup", "POST", "/v1/deployments/app-1/backups", `{"target":"b2"}`, Deps{Backup: &fakeBackup{err: broken}}, "bucket gone"},
		{"verify", "POST", "/v1/deployments/app-1/backups/verify", verifyBody, Deps{Verifier: &fakeVerifier{err: broken}, Open: openOK}, "bucket gone"},
		{"delete", "DELETE", "/v1/backups/" + backupID + "?target=b2&deployment_id=app-1", "", Deps{Deleter: failingDeleter{}}, "bucket gone"},
		{
			"hook warnings", "POST", "/v1/deployments/app-1/backups", `{"target":"b2"}`,
			Deps{Backup: &fakeBackup{res: &backup.BackupResult{HookWarnings: []string{"db: dump was slow"}}}}, "dump was slow",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := &resultOps{}
			c.d.Ops, c.d.Targets, c.d.Log = o, &fakeTargets{}, log
			if rr := caller(t, c.d)("admin", c.method, c.path, c.body); rr.Code != http.StatusAccepted {
				t.Fatalf("status = %d: %s", rr.Code, rr.Body)
			}
			if got := fmt.Sprint(o.wait(t)); !strings.Contains(got, c.want) {
				t.Errorf("operation ended with %s, want %q", got, c.want)
			}
		})
	}
}

type failingDeleter struct{}

func (failingDeleter) DeleteBackup(context.Context, string, string, string) (*backup.DeleteResult, error) {
	return nil, errors.New("bucket gone")
}

func TestRestore_Refusals(t *testing.T) {
	good := newRestoreReq()
	none := good
	none.RestoreFrom = nil
	for name, c := range map[string]struct {
		req    apitypes.DeploymentRequest
		change func(*Deps)
		want   string
	}{
		"nothing to restore": {none, func(*Deps) {}, "restore_from"},
		"unknown target":     {good, func(d *Deps) { d.Targets = &fakeTargets{err: errors.New("none")} }, "target not found"},
		"key does not open": {good, func(d *Deps) {
			d.Open = func(apitypes.SealedValue, []byte) ([]byte, error) { return nil, errors.New("wrong key") }
		}, "sealed_key"},
		"no operation": {good, func(d *Deps) { d.Ops = &fakeOps{err: errors.New("database closed")} }, "database closed"},
	} {
		d := Deps{Restorer: &fakeRestorer{}, Open: openOK, Targets: &fakeTargets{}, Ops: &fakeOps{}}
		c.change(&d)
		if _, err := (&handlers{d: d}).Restore(context.Background(), c.req); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	if _, err := openRestoreKey(nil, apitypes.SealedValue{}, "app-1"); err == nil {
		t.Error("no unsealer: no error")
	}
}

// Overrides win over the same fields of the create body, one by one.
func TestRestoreOverrides_Merge(t *testing.T) {
	req := newRestoreReq()
	req.Env = map[string]string{"A": "1", "B": "1"}
	req.Overrides = &apitypes.RestoreOverrides{Env: map[string]string{"B": "2"}, Resources: &apitypes.Resources{}}
	got := restoreOverrides(req)
	if got == nil || got.Resources == nil || got.Env["A"] != "1" || got.Env["B"] != "2" || req.Env["B"] != "1" {
		t.Errorf("overrides = %+v, request env = %v", got, req.Env)
	}
}

func TestTargetFromWire(t *testing.T) {
	yes := true
	key := strings.Repeat("k", 32)
	in := apitypes.BackupTarget{
		Endpoint: "https://s3", Bucket: "bkt", PathStyle: &yes,
		SealedCredentials: &apitypes.SealedValue{CT: "enc-1"},
		Recipients:        []apitypes.Recipient{{KID: "r1", Pub: base64.StdEncoding.EncodeToString([]byte(key))}, {KID: "r2", Pub: "short"}},
	}
	target, sealed := TargetFromWire("b2", in)
	if !target.PathStyle || sealed.CT != "enc-1" || len(target.Recipients) != 2 {
		b, _ := json.Marshal(target)
		t.Fatalf("target = %s, sealed %q", b, sealed.CT)
	}
	if string(target.Recipients[0].Pub[:]) != key || target.Recipients[1].Pub != [32]byte{} {
		t.Errorf("recipients = %+v", target.Recipients)
	}
}

func TestSortBackups_SameTime(t *testing.T) {
	items := []apitypes.BackupInfo{{DeploymentID: "b", BackupID: "1"}, {DeploymentID: "a", BackupID: "2"}, {DeploymentID: "a", BackupID: "1"}}
	sortBackups(items)
	if items[0].BackupID != "1" || items[0].DeploymentID != "a" || items[2].DeploymentID != "b" {
		t.Errorf("order = %+v", items)
	}
}
