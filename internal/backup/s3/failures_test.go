// SPDX-License-Identifier: Apache-2.0

package s3

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const testSecret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"

// signedAsReceived reports whether the signature of r covers what arrived,
// the way a store checks it.
func signedAsReceived(t *testing.T, r *http.Request) bool {
	t.Helper()
	at, err := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
	if err != nil {
		t.Errorf("x-amz-date: %v", err)
		return false
	}
	auth := r.Header.Get("Authorization")
	_, rest, _ := strings.Cut(auth, "SignedHeaders=")
	names, _, _ := strings.Cut(rest, ",")
	again := &http.Request{Method: r.Method, URL: r.URL, Host: r.Host, Header: http.Header{}}
	for _, name := range strings.Split(names, ";") {
		if v := r.Header.Values(name); name != "host" && len(v) > 0 {
			again.Header[http.CanonicalHeaderKey(name)] = v
		}
	}
	s := &sigV4Signer{accessKey: "AKIDEXAMPLE", secretKey: testSecret, region: "us-east-1", now: at}
	if err := s.sign(again, r.Header.Get("X-Amz-Content-Sha256")); err != nil {
		t.Error(err)
	}
	return again.Header.Get("Authorization") == auth
}

// clock returns a time that moves on by a minute with every call.
func clock() func() time.Time {
	now := time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC)
	return func() time.Time { now = now.Add(time.Minute); return now }
}

// A request that is sent again after a 503 or a broken connection has its
// whole body and a valid signature.
func TestClient_RetrySendsTheSameAgain(t *testing.T) {
	for name, fail := range map[string]func(http.ResponseWriter){
		"503":               func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) },
		"broken connection": func(http.ResponseWriter) { panic(http.ErrAbortHandler) },
	} {
		t.Run(name, func(t *testing.T) {
			f, _ := newFakeS3()
			var mu sync.Mutex
			attempts := map[string]int{}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				id := r.Method + r.URL.String()
				mu.Lock()
				attempts[id]++
				n := attempts[id]
				mu.Unlock()
				if !signedAsReceived(t, r) {
					t.Errorf("%s, attempt %d: bad signature", id, n)
				}
				if n == 1 {
					fail(w)
					return
				}
				f.handle(w, r)
			}))
			defer srv.Close()
			c := newTestClient(t, srv.URL)
			c.opts.Clock = clock()
			c.opts.PartSize = 4
			ctx := context.Background()
			if err := c.PutObject(ctx, "one", []byte("hello")); err != nil {
				t.Fatal(err)
			}
			if err := c.UploadStream(ctx, "parts", strings.NewReader("12345678")); err != nil {
				t.Fatal(err)
			}
			for key, want := range map[string]string{"one": "hello", "parts": "12345678"} {
				if got, err := c.GetObjectBytes(ctx, key); err != nil || string(got) != want {
					t.Errorf("%s = %q, %v; want %q", key, got, err, want)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			for id, n := range attempts {
				if n != 2 {
					t.Errorf("%s took %d attempts", id, n)
				}
			}
		})
	}
}

// S3 answers a failed completion with status 200 and an error document.
func TestClient_CompleteWithErrorBody(t *testing.T) {
	aborted := false
	answer := "<Error><Code>InternalError</Code></Error>"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch q := r.URL.Query(); {
		case q.Has("uploads"):
			_, _ = io.WriteString(w, "<R><UploadId>u</UploadId></R>")
		case r.Method == http.MethodDelete:
			aborted = true
		case r.Method == http.MethodPost:
			_, _ = io.WriteString(w, answer)
		default:
			w.Header().Set("ETag", `"x"`)
		}
	}))
	defer srv.Close()
	c := newTestClient(t, srv.URL)
	if err := c.UploadStream(context.Background(), "k", strings.NewReader("x")); err == nil || !strings.Contains(err.Error(), "InternalError") {
		t.Errorf("err = %v, want InternalError", err)
	}
	if !aborted {
		t.Error("the upload was not aborted")
	}
	answer = "not XML"
	if err := c.UploadStream(context.Background(), "k", strings.NewReader("x")); err == nil {
		t.Error("an answer that is not XML: no error")
	}
}

// operations is every call of the client that sends a request.
func operations(c *Client) map[string]func(context.Context) error {
	up := &uploader{c: c, key: "k", uploadID: "u"}
	return map[string]func(context.Context) error{
		"put":      func(ctx context.Context) error { return c.PutObject(ctx, "k", []byte("x")) },
		"get":      func(ctx context.Context) error { return c.GetObject(ctx, "k", io.Discard, "bytes=0-1") },
		"head":     func(ctx context.Context) error { return c.HeadObject(ctx, "k") },
		"delete":   func(ctx context.Context) error { return c.DeleteObject(ctx, "k") },
		"list":     func(ctx context.Context) error { _, err := c.ListObjects(ctx, "k"); return err },
		"begin":    func(ctx context.Context) error { _, err := c.BeginMultipartUpload(ctx, "k"); return err },
		"part":     func(ctx context.Context) error { return up.UploadPart(ctx, 1, strings.NewReader("x")) },
		"complete": func(ctx context.Context) error { _, err := up.Complete(ctx); return err },
	}
}

func TestClient_EveryOperationReportsFailure(t *testing.T) {
	status := http.StatusForbidden
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "AccessDenied")
	}))
	defer srv.Close()
	c := newTestClient(t, srv.URL)
	for name, call := range operations(c) {
		var he *HTTPError
		if err := call(context.Background()); !errors.As(err, &he) || he.StatusCode != http.StatusForbidden || !strings.Contains(he.Error(), "403") {
			t.Errorf("%s: %v, want a 403", name, err)
		}
	}
	// A server that stays down ends the retries; a cancelled call does not
	// wait for them.
	status = http.StatusBadGateway
	cancelled, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	for name, call := range operations(c) {
		var he *HTTPError
		if err := call(context.Background()); !errors.As(err, &he) || he.StatusCode != http.StatusBadGateway {
			t.Errorf("%s: %v, want a 502", name, err)
		}
		if err := call(cancelled); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s, cancelled: %v", name, err)
		}
	}
	srv.Close()
	for name, call := range operations(c) {
		if err := call(context.Background()); err == nil {
			t.Errorf("%s without a server: no error", name)
		}
	}
	bad := newTestClient(t, srv.URL)
	bad.opts.Bucket = "b\x7f"
	for name, call := range operations(bad) {
		if err := call(context.Background()); err == nil {
			t.Errorf("%s with a bad bucket name: no error", name)
		}
	}
}

func TestClient_OddAnswers(t *testing.T) {
	answer, status := "", http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)
	}))
	defer srv.Close()
	c := newTestClient(t, srv.URL)
	ctx := context.Background()
	for _, answer = range []string{"not XML", "<R></R>"} {
		if _, err := c.BeginMultipartUpload(ctx, "k"); err == nil {
			t.Errorf("begin answered with %q: no error", answer)
		}
	}
	answer = "["
	if _, err := c.ListObjects(ctx, ""); err == nil {
		t.Error("a list that is not XML: no error")
	}
	up := &uploader{c: c}
	if err := up.UploadPart(ctx, 1, strings.NewReader("x")); err == nil {
		t.Error("a part without ETag: no error")
	}
	if err := up.UploadPart(ctx, 1, &errReader{err: io.ErrNoProgress}); !errors.Is(err, io.ErrNoProgress) {
		t.Errorf("a part that cannot be read: %v", err)
	}
	status, answer = http.StatusNotFound, ""
	if err := c.DeleteObject(ctx, "k"); err != nil {
		t.Errorf("deleting a missing object: %v", err)
	}
	if _, err := c.GetObjectBytes(ctx, "k"); !Is404(err) || !strings.Contains(err.Error(), "Not Found") {
		t.Errorf("a missing object: %v", err)
	}
	if got := (&HTTPError{StatusCode: 500}).Error(); !strings.HasSuffix(got, "500") {
		t.Errorf("error = %s", got)
	}
}

func TestListObjects_Pages(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("continuation-token") {
		case "":
			_, _ = io.WriteString(w, `<L><IsTruncated>true</IsTruncated><NextContinuationToken>a+b</NextContinuationToken><Contents><Key>1</Key></Contents></L>`)
		case "a+b":
			_, _ = io.WriteString(w, `<L><IsTruncated>true</IsTruncated><Contents><Key>2</Key><LastModified>2026-09-21T00:00:00Z</LastModified></Contents></L>`)
		}
	}))
	defer srv.Close()
	got, err := newTestClient(t, srv.URL).ListObjects(context.Background(), "")
	if err != nil || len(got) != 2 || got[1].LastModified.Year() != 2026 {
		t.Errorf("list = %+v, %v", got, err)
	}
}

func TestNew(t *testing.T) {
	secret := testSecret
	good := Options{Endpoint: "https://user:pw@s3.example.com", Bucket: "b", AccessKey: "a", SecretKey: &secret, HTTPClient: &http.Client{Transport: http.DefaultTransport}}
	c, err := New(good)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.hoster("/k", "b", "k"); got != "https://b.s3.example.com/k" {
		t.Errorf("virtual host URL = %s", got)
	}
	for name, change := range map[string]func(*Options){
		"endpoint":   func(o *Options) { o.Endpoint = "https://%zz" },
		"scheme":     func(o *Options) { o.Endpoint = "ftp://s3" },
		"bucket":     func(o *Options) { o.Bucket = "" },
		"access key": func(o *Options) { o.AccessKey = "" },
		"secret key": func(o *Options) { o.SecretKey = nil },
	} {
		o := good
		change(&o)
		if _, err := New(o); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("bad %s: %v", name, err)
		}
	}
	if got := redactURL("https://user:pw@s3.example.com"); got != "https://s3.example.com" {
		t.Errorf("redacted = %s", got)
	}
}

func TestRateReader(t *testing.T) {
	r := newRateReader(context.Background(), strings.NewReader("abc"), 0)
	if b, err := io.ReadAll(r); err != nil || string(b) != "abc" {
		t.Errorf("no limit: %q, %v", b, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r = newRateReader(ctx, bytes.NewReader(make([]byte, 100)), 1)
	r.sent = 1000
	if _, err := r.Read(make([]byte, 1)); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}
