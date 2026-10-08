// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"encoding/json"
	"math/rand"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/backup"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/seal"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// newBackupTargets builds the production store over a temp state DB with
// a real keypair for the credentials round trip.
func newBackupTargets(t *testing.T) (*backupTargets, []byte, []byte) {
	t.Helper()
	st := testutil.TempStore(t)
	pub, priv, err := seal.GenerateKeyPair(rand.New(rand.NewSource(7)))
	if err != nil {
		t.Fatalf("keypair: %v", err)
	}
	s := &backupTargets{st: st, open: func(ctx context.Context, sv apitypes.SealedValue, aad []byte) ([]byte, error) {
		return seal.Open(priv, sv, aad)
	}}
	return s, pub, priv
}

func TestBackupTargetsPutGetAll(t *testing.T) {
	s, pub, _ := newBackupTargets(t)
	ctx := context.Background()

	if all, err := s.All(ctx); err != nil || len(all) != 0 {
		t.Fatalf("empty All = %v (err %v)", all, err)
	}
	if _, err := s.Get(ctx, "minio"); err == nil {
		t.Fatal("expected not-found error")
	}

	cred, err := json.Marshal(backup.Credentials{AccessKeyID: "AKIA", SecretAccessKey: "sk"})
	if err != nil {
		t.Fatal(err)
	}
	sv, err := seal.Seal(pub, cred, seal.AADBackupTarget("minio"), rand.New(rand.NewSource(8)))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, "minio", backup.Target{
		Name: "minio", Endpoint: "https://s3.example.com", Bucket: "agent-backups", PathStyle: true,
	}, sv); err != nil {
		t.Fatalf("Put: %v", err)
	}

	got, err := s.Get(ctx, "minio")
	if err != nil || got.Endpoint != "https://s3.example.com" {
		t.Fatalf("Get = %+v (err %v)", got, err)
	}
	all, err := s.All(ctx)
	if err != nil || len(all) != 1 || all[0].Name != "minio" {
		t.Fatalf("All = %+v (err %v)", all, err)
	}

	creds, err := s.Credentials(ctx, "minio")
	if err != nil || creds.AccessKeyID != "AKIA" || creds.SecretAccessKey != "sk" {
		t.Fatalf("Credentials = %+v (err %v)", creds, err)
	}

	// Replace keeps a single entry.
	if err := s.Put(ctx, "minio", backup.Target{Name: "minio", Endpoint: "https://other"}, apitypes.SealedValue{}); err != nil {
		t.Fatal(err)
	}
	all, _ = s.All(ctx)
	if len(all) != 1 || all[0].Endpoint != "https://other" {
		t.Fatalf("All after replace = %+v", all)
	}
	creds, err = s.Credentials(ctx, "minio")
	if err != nil || creds != (backup.Credentials{}) {
		t.Fatalf("sealed cleared but Credentials = %+v (err %v)", creds, err)
	}
}

func TestBackupDeploymentStateSetLastBackupAt(t *testing.T) {
	st := testutil.TempStore(t)
	d := backupDeploymentState{st: st}
	ctx := context.Background()
	if err := d.SetLastBackupAt(ctx, "app-1", time.Now()); err != nil {
		t.Fatalf("SetLastBackupAt: %v", err)
	}
	raw, err := st.KVGet(ctx, backupLastBackupKey+"app-1")
	if err != nil || len(raw) == 0 {
		t.Fatalf("KVGet = %q (err %v)", raw, err)
	}
}

func TestBackupTargetsCredentialsMissingTarget(t *testing.T) {
	s, _, _ := newBackupTargets(t)
	_, err := s.Credentials(context.Background(), "nope")
	if err == nil {
		t.Fatal("expected error for unknown target")
	}
}
