// SPDX-License-Identifier: Apache-2.0

package s3

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
)

// fakeS3 is an in-memory S3 server for tests (single + multipart ops).
type fakeS3 struct {
	mu      sync.Mutex
	objects map[string][]byte         // key -> bytes
	parts   map[string]map[int][]byte // uploadID -> part# -> bytes
	nextUID int
}

func newFakeS3() (*fakeS3, string) {
	f := &fakeS3{objects: map[string][]byte{}, parts: map[string]map[int][]byte{}}
	srv := httptest.NewServer(http.HandlerFunc(f.handle))
	u := srv.URL
	return f, u
}

func (f *fakeS3) handle(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimPrefix(r.URL.Path, "/")
	// Path-style addressing: strip the bucket segment from the object key.
	key = stripBucket(key)
	q := r.URL.Query()

	f.mu.Lock()
	defer f.mu.Unlock()

	// Initiate multipart.
	if q.Has("uploads") {
		f.nextUID++
		uid := fmt.Sprintf("up-%d", f.nextUID)
		f.parts[uid] = map[int][]byte{}
		_ = xmlNew(w, 200, struct {
			XMLName  xml.Name `xml:"InitiateMultipartUploadResult"`
			Bucket   string   `xml:"Bucket"`
			Key      string   `xml:"Key"`
			UploadID string   `xml:"UploadId"`
		}{Bucket: "test-bucket", Key: key, UploadID: uid})
		return
	}

	uid := q.Get("uploadId")
	if uid != "" {
		switch r.Method {
		case http.MethodPut: // upload part
			body, _ := io.ReadAll(r.Body)
			pn := atoi(q.Get("partNumber"))
			f.parts[uid][pn] = body
			w.Header().Set("ETag", `"`+etagHex(body)+`"`)
			w.WriteHeader(200)
		case http.MethodPost: // complete
			_ = bodyRead(r)
			// Concatenate parts in part-number order.
			var ids []int
			for pn := range f.parts[uid] {
				ids = append(ids, pn)
			}
			sort.Ints(ids)
			var all []byte
			for _, pn := range ids {
				all = append(all, f.parts[uid][pn]...)
			}
			f.objects[key] = all
			_ = xmlNew(w, 200, struct {
				XMLName xml.Name `xml:"CompleteMultipartUploadResult"`
				ETag    string   `xml:"ETag"`
			}{ETag: `"` + etagHex(all) + `"`})
		case http.MethodDelete: // abort
			delete(f.parts, uid)
			w.WriteHeader(204)
		default:
			w.WriteHeader(405)
		}
		return
	}

	switch r.Method {
	case http.MethodPut:
		body, _ := io.ReadAll(r.Body)
		f.objects[key] = body
		h := md5.Sum(body)
		if r.Header.Get("Content-MD5") != base64.StdEncoding.EncodeToString(h[:]) {
			w.WriteHeader(400)
			return
		}
		// Like S3: the hex md5, not the base64 of Content-MD5.
		w.Header().Set("ETag", `"`+hex.EncodeToString(h[:])+`"`)
		w.WriteHeader(200)
	case http.MethodGet:
		if q.Get("list-type") == "2" {
			f.list(w, q.Get("prefix"))
			return
		}
		obj, ok := f.objects[key]
		if !ok {
			w.WriteHeader(404)
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write(obj)
	case http.MethodHead:
		if _, ok := f.objects[key]; !ok {
			w.WriteHeader(404)
			return
		}
		w.WriteHeader(200)
	case http.MethodDelete:
		delete(f.objects, key)
		w.WriteHeader(204)
	default:
		w.WriteHeader(405)
	}
}

func (f *fakeS3) list(w http.ResponseWriter, prefix string) {
	var keys []string
	for k := range f.objects {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var contents []listObjXML
	for _, k := range keys {
		contents = append(contents, listObjXML{Key: k, Size: int64(len(f.objects[k]))})
	}
	_ = xmlNew(w, 200, struct {
		XMLName  xml.Name     `xml:"ListBucketResult"`
		Contents []listObjXML `xml:"Contents"`
	}{Contents: contents})
}

type listObjXML struct {
	Key  string `xml:"Key"`
	Size int64  `xml:"Size"`
}

func xmlNew(w http.ResponseWriter, code int, v interface{}) error {
	var b bytes.Buffer
	if err := xml.NewEncoder(&b).Encode(v); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(code)
	_, _ = w.Write(b.Bytes())
	return nil
}

func etagHex(b []byte) string { return hex.EncodeToString(sumSHA256(b)) }

// stripBucket removes the leading "<bucket>/" from a path-style object key.
func stripBucket(key string) string {
	if before, after, ok := strings.Cut(key, "/"); ok && before == "test-bucket" {
		return after
	}
	return key
}

func bodyRead(r *http.Request) []byte {
	b, _ := io.ReadAll(r.Body)
	return b
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func sumSHA256(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

func newTestClient(t *testing.T, u string) *Client {
	t.Helper()
	secret := "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
	c, err := New(Options{
		Endpoint:  u,
		Region:    "us-east-1",
		Bucket:    "test-bucket",
		PathStyle: true,
		AccessKey: "AKIDEXAMPLE",
		SecretKey: &secret,
		Insecure:  true,
	})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	return c
}

func TestClient_PlainHTTPRefusedUnlessInsecure(t *testing.T) {
	secret := "x"
	if _, err := New(Options{Endpoint: "http://localhost:0", Bucket: "b", AccessKey: "a", SecretKey: &secret}); err == nil {
		t.Fatal("expected plain HTTP to be refused")
	}
	if _, err := New(Options{Endpoint: "http://localhost:0", Bucket: "b", AccessKey: "a", SecretKey: &secret, Insecure: true}); err != nil {
		t.Fatalf("insecure plain HTTP should be allowed: %v", err)
	}
}

func TestClient_PutGetHeadDelete(t *testing.T) {
	_, u := newFakeS3()
	c := newTestClient(t, u)
	if err := c.PutObject(context.Background(), "k1", []byte("hello")); err != nil {
		t.Fatalf("put: %v", err)
	}
	got, err := c.GetObjectBytes(context.Background(), "k1")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if string(got) != "hello" {
		t.Fatalf("mismatch: got %q", got)
	}
	if err := c.HeadObject(context.Background(), "k1"); err != nil {
		t.Fatalf("head: %v", err)
	}
	if err := c.DeleteObject(context.Background(), "k1"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := c.HeadObject(context.Background(), "k1"); !Is404(err) {
		t.Fatalf("expected 404 after delete, got %v", err)
	}
}

func TestClient_GetMissingReturns404(t *testing.T) {
	_, u := newFakeS3()
	c := newTestClient(t, u)
	_, err := c.GetObjectBytes(context.Background(), "nope")
	if !Is404(err) {
		t.Fatalf("expected 404, got %v", err)
	}
}

func TestClient_ListObjects(t *testing.T) {
	_, u := newFakeS3()
	c := newTestClient(t, u)
	for _, k := range []string{"pre/a", "pre/b", "other/c"} {
		if err := c.PutObject(context.Background(), k, []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := c.ListObjects(context.Background(), "pre/")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2, got %d", len(entries))
	}
	found := map[string]bool{}
	for _, e := range entries {
		found[e.Key] = true
	}
	if !found["pre/a"] || !found["pre/b"] {
		t.Fatalf("list entries wrong: %v", found)
	}
}

func TestClient_MultipartUploadComplete(t *testing.T) {
	f, u := newFakeS3()
	c := newTestClient(t, u)
	up, err := c.BeginMultipartUpload(context.Background(), "big")
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	part1 := bytes.Repeat([]byte("a"), 100)
	if err := up.UploadPart(context.Background(), 1, bytes.NewReader(part1)); err != nil {
		t.Fatalf("part1: %v", err)
	}
	if err := up.UploadPart(context.Background(), 2, bytes.NewReader([]byte("b"))); err != nil {
		t.Fatalf("part2: %v", err)
	}
	if up.Count() != 2 {
		t.Fatalf("expected 2 parts")
	}
	etag, err := up.Complete(context.Background())
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	if etag == "" {
		t.Fatal("empty etag")
	}
	got, err := c.GetObjectBytes(context.Background(), "big")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	want := append(append([]byte{}, part1...), 'b')
	if string(got) != string(want) {
		t.Fatalf("multipart concat mismatch: got %q", got)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.parts) == 0 {
		t.Fatal("parts map missing")
	}
}

func TestClient_MultipartAbort(t *testing.T) {
	f, u := newFakeS3()
	c := newTestClient(t, u)
	up, err := c.BeginMultipartUpload(context.Background(), "big")
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if err := up.Abort(context.Background()); err != nil {
		t.Fatalf("abort: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.parts) != 0 {
		t.Fatal("parts map should be empty after abort")
	}
}
