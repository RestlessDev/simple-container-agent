// SPDX-License-Identifier: Apache-2.0

package backupapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/backup"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// stubBucket is a path-style single-bucket S3 stub with ListObjectsV2.
type stubBucket struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func newStubBucket(t *testing.T) (*stubBucket, *httptest.Server) {
	t.Helper()
	b := &stubBucket{objects: map[string][]byte{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/")
		b.mu.Lock()
		defer b.mu.Unlock()
		if rest == "bkt" || rest == "bkt/" {
			prefix := r.URL.Query().Get("prefix")
			keys := make([]string, 0, len(b.objects))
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
		obj, ok := b.objects[strings.TrimPrefix(rest, "bkt/")]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(obj)
	}))
	t.Cleanup(srv.Close)
	return b, srv
}

func (b *stubBucket) putManifest(t *testing.T, key, depID, backupID string, created time.Time, sizes ...int64) {
	t.Helper()
	m := apitypes.Manifest{V: 1, BackupID: backupID, DeploymentID: depID, CreatedAt: created}
	for i, s := range sizes {
		m.Parts = append(m.Parts, apitypes.ManifestPart{Name: fmt.Sprintf("p.%03d", i), Size: s, SHA256: "00"})
	}
	raw, _ := json.Marshal(m)
	b.mu.Lock()
	b.objects[key] = raw
	b.mu.Unlock()
}

// bucketTargets serves one target pointing at the stub bucket.
type bucketTargets struct {
	fakeTargets
	t backup.Target
}

func (f *bucketTargets) Get(ctx context.Context, name string) (backup.Target, error) {
	if name != f.t.Name {
		return backup.Target{}, context.Canceled
	}
	return f.t, nil
}
func (f *bucketTargets) All(ctx context.Context) ([]backup.Target, error) {
	return []backup.Target{f.t}, nil
}

func discoverFixture(t *testing.T) *handlers {
	t.Helper()
	b, srv := newStubBucket(t)
	t0 := time.Date(2026, 9, 20, 3, 0, 0, 0, time.UTC)
	b.putManifest(t, "prod/app-a/2026-09-20T03-00-00Z/manifest.json", "app-a", "2026-09-20T03-00-00Z", t0, 10, 20)
	b.putManifest(t, "prod/app-a/2026-09-21T03-00-00Z/manifest.json", "app-a", "2026-09-21T03-00-00Z", t0.Add(24*time.Hour), 5)
	b.putManifest(t, "prod/app-b/2026-09-20T03-00-00Z/manifest.json", "app-b", "2026-09-20T03-00-00Z", t0, 7)
	b.mu.Lock()
	b.objects["prod/app-a/2026-09-20T03-00-00Z/volumes/x.tar.zst.enc.000"] = []byte("ct")
	b.objects["prod/junk/manifest.json"] = []byte("not json")
	b.mu.Unlock()
	return &handlers{d: Deps{
		Targets: &bucketTargets{t: backup.Target{
			Name: "b2", Endpoint: srv.URL, Region: "us-east-1", Bucket: "bkt", Prefix: "prod", PathStyle: true,
		}},
		AllowInsecure: true,
	}}
}

func decodeBackupList(t *testing.T, rec *httptest.ResponseRecorder) []apitypes.BackupInfo {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	var out apitypes.List[apitypes.BackupInfo]
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %s: %v", rec.Body.String(), err)
	}
	if out.Items == nil {
		t.Fatalf("items must be an array, got %s", rec.Body.String())
	}
	return out.Items
}

// guide §16.5: GET /backups?target=&prefix= discovers by object prefix,
// whatever depth the prefix stops at.
func TestDiscover_ByTargetPrefixAndDeploymentPrefix(t *testing.T) {
	h := discoverFixture(t)
	for _, tc := range []struct {
		prefix string
		want   int
	}{
		{"", 3}, // defaults to the target prefix
		{"prod", 3},
		{"prod/", 3},
		{"prod/app-a/", 2},
		{"prod/app-a/2026-09-21T03-00-00Z/", 1},
		{"prod/nope/", 0},
	} {
		req := httptest.NewRequest(http.MethodGet, "/v1/backups?target=b2&prefix="+tc.prefix, nil)
		rec := httptest.NewRecorder()
		h.discover(rec, req)
		items := decodeBackupList(t, rec)
		if len(items) != tc.want {
			t.Fatalf("prefix %q: %d items (%+v), want %d", tc.prefix, len(items), items, tc.want)
		}
		for _, it := range items {
			if it.Target != "b2" || it.BackupID == "" || it.DeploymentID == "" {
				t.Fatalf("prefix %q: bad item %+v", tc.prefix, it)
			}
		}
	}
}

func TestDiscover_ItemsCarryBytesAndNewestFirst(t *testing.T) {
	h := discoverFixture(t)
	req := httptest.NewRequest(http.MethodGet, "/v1/backups?target=b2&prefix=prod/app-a/", nil)
	rec := httptest.NewRecorder()
	h.discover(rec, req)
	items := decodeBackupList(t, rec)
	if items[0].BackupID != "2026-09-21T03-00-00Z" || items[0].Bytes != 5 {
		t.Fatalf("first = %+v, want newest with bytes 5", items[0])
	}
	if items[1].Bytes != 30 {
		t.Fatalf("second bytes = %d, want 30 (sum of parts)", items[1].Bytes)
	}
}

func TestDiscover_TargetRequiredAndUnknown(t *testing.T) {
	h := discoverFixture(t)
	rec := httptest.NewRecorder()
	h.discover(rec, httptest.NewRequest(http.MethodGet, "/v1/backups", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("no target: status %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.discover(rec, httptest.NewRequest(http.MethodGet, "/v1/backups?target=nope", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown target: status %d", rec.Code)
	}
}

// GET /deployments/{id}/backups: only that deployment, all targets when
// no ?target= is given.
func TestListDeploymentBackups_FiltersByDeployment(t *testing.T) {
	h := discoverFixture(t)
	for _, q := range []string{"", "?target=b2"} {
		req := httptest.NewRequest(http.MethodGet, "/v1/deployments/app-a/backups"+q, nil)
		req.SetPathValue("id", "app-a")
		rec := httptest.NewRecorder()
		h.list(rec, req)
		items := decodeBackupList(t, rec)
		if len(items) != 2 {
			t.Fatalf("query %q: %d items, want 2", q, len(items))
		}
		for _, it := range items {
			if it.DeploymentID != "app-a" {
				t.Fatalf("query %q: foreign item %+v", q, it)
			}
		}
	}
}

// Recipient keys and restore data keys are "base64" in the guide; padded
// and unpadded, standard and URL alphabets are all accepted.
func TestDecodeRecipientPub_AcceptsBase64Variants(t *testing.T) {
	var want [32]byte
	for i := range want {
		want[i] = byte(250 - i) // forces '+'/'/' vs '-'/'_' differences
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
	} {
		if got := decodeRecipientPub(enc.EncodeToString(want[:])); got != want {
			t.Fatalf("encoding %v: decoded %x", enc, got)
		}
	}
	if got := decodeRecipientPub("not base64!"); got != ([32]byte{}) {
		t.Fatal("garbage must decode to the zero key (wrap then fails loudly)")
	}
}
