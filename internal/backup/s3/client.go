// SPDX-License-Identifier: Apache-2.0

// Package s3 is a small S3-compatible HTTP client (AWS S3, Backblaze B2,
// Cloudflare R2, Wasabi, MinIO) with hand-rolled SigV4 signing, multipart
// upload, retries and a bandwidth cap. It knows nothing about backups;
// the orchestrator (internal/backup) uses it to move objects.
package s3

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DefaultPartSize is 16 MiB, comfortably above B2's 5 MiB multipart
// minimum and a good round trip per part.
const DefaultPartSize = 16 << 20

// Options configures a Client. Endpoint and Bucket are required.
type Options struct {
	Endpoint  string // scheme://host[:port]
	Region    string
	Bucket    string
	Prefix    string // target.prefix is applied by the caller, not here
	PathStyle bool   // false => virtual-host (bucket.myhost); true => /bucket/key
	AccessKey string
	SecretKey *string // held via secret values by the caller; plain here

	// Insecure allows plain-HTTP endpoints (MinIO in development). The
	// caller must gate this behind backup.allow_insecure_endpoint.
	Insecure bool

	// PartSize for multipart uploads (default DefaultPartSize).
	PartSize int64
	// BandwidthLimitBytesPerS caps upload throughput (0 = unlimited).
	BandwidthLimitBytesPerS int64
	// Clock lets tests drive signing time.
	Clock func() time.Time
	// Logger receives redacted debug output.
	Logger *slog.Logger
	// HTTPClient overrides the default (tests inject a fake S3 server).
	HTTPClient *http.Client
}

func (o Options) partSize() int64 {
	if o.PartSize > 0 {
		return o.PartSize
	}
	return DefaultPartSize
}

func (o Options) clock() time.Time {
	if o.Clock != nil {
		return o.Clock()
	}
	return time.Now()
}

type Client struct {
	opts   Options
	hoster func(path, bucket, key string) string
	rt     http.RoundTripper
	log    *slog.Logger
}

// New builds a Client from Options. It refuses plain HTTP unless Insecure
// is set, which is the caller's job to gate.
func New(o Options) (*Client, error) {
	u, err := url.Parse(o.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("s3: bad endpoint %q: %w", redactURL(o.Endpoint), err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("s3: endpoint scheme must be https or http: %q", u.Scheme)
	}
	if u.Scheme == "http" && !o.Insecure {
		return nil, ErrPlainHTTPSRequired
	}
	if o.Bucket == "" {
		return nil, errors.New("s3: bucket is required")
	}
	if o.AccessKey == "" {
		return nil, errors.New("s3: access key is required")
	}
	if o.SecretKey == nil {
		return nil, errors.New("s3: secret key is required")
	}

	hc := o.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 0}
	}
	log := o.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	c := &Client{opts: o, log: log}
	if hc.Transport != nil {
		c.rt = hc.Transport
	} else {
		c.rt = http.DefaultTransport
	}

	endpointHost := hostOf(u)
	c.hoster = func(path, bucket, key string) string {
		if o.PathStyle {
			return o.Endpoint + "/" + pathEscape(bucket) + path
		}
		vhost := "https://" + bucket + "." + endpointHost
		return vhost + path
	}
	return c, nil
}

var ErrPlainHTTPSRequired = errors.New("s3: refusing plain HTTP endpoint; set backup.allow_insecure_endpoint to allow")

func hostOf(u *url.URL) string { return u.Host }

func pathEscape(s string) string {
	return strings.ReplaceAll(s, " ", "%20")
}

// redactURL strips any userinfo credentials from a URL for logs.
func redactURL(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return "<unparseable>"
	}
	p.User = nil
	return p.String()
}

// Key joins the target prefix, deployment and backup into an object key.
func (c *Client) key(parts ...string) string {
	const sep = "/"
	var b strings.Builder
	for i, p := range parts {
		if p == "" {
			continue
		}
		if i > 0 && !strings.HasSuffix(b.String(), sep) {
			b.WriteString(sep)
		}
		b.WriteString(p)
	}
	return b.String()
}

// sign signs a request for object storage.
func (c *Client) sign(req *http.Request, payload string) error {
	s := &sigV4Signer{accessKey: c.opts.AccessKey, secretKey: *c.opts.SecretKey, region: c.opts.Region, now: c.opts.clock()}
	return s.sign(req, payload)
}

// do performs one request with retries on transient 5xx/network errors,
// honoring ctx cancellation. For retries the body must be re-readable; a
// *bytes.Reader or *bytes.Buffer-backed reader is seeked back to the start.
func (c *Client) do(ctx context.Context, req *http.Request, payload string) (*http.Response, error) {
	const maxAttempts = 3
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		// Re-sign each attempt so the date stays fresh.
		if err := c.sign(req, payload); err != nil {
			return nil, err
		}
		// Rewind a seekable body for the retry (PutObject passes a
		// *bytes.Reader). Streamed multipart uploads retry individual parts
		// inside the multipart code and never hit this path.
		if attempt > 1 && req.Body != nil {
			if seek, ok := req.Body.(io.Seeker); ok {
				if _, err := seek.Seek(0, io.SeekStart); err != nil {
					return nil, err
				}
			}
		}
		resp, err := c.rt.RoundTrip(req)
		if err != nil {
			lastErr = err
			if attempt < maxAttempts {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(backoffFor(attempt)):
				}
				continue
			}
			return nil, lastErr
		}
		if resp.StatusCode >= 500 && resp.StatusCode <= 599 {
			defer resp.Body.Close()
			lastErr = &HTTPError{StatusCode: resp.StatusCode, Message: "transient server error"}
			if attempt < maxAttempts {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(backoffFor(attempt)):
				}
				continue
			}
			return nil, lastErr
		}
		return resp, nil
	}
	return nil, lastErr
}

func backoffFor(attempt int) time.Duration {
	return time.Duration(attempt*attempt) * 100 * time.Millisecond
}

// HTTPError is a non-2xx response from the object store.
type HTTPError struct {
	StatusCode int
	Message    string
}

func (e *HTTPError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("s3: object store returned %d: %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("s3: object store returned %d", e.StatusCode)
}

// Is404 reports whether err is a 404 NotFound response.
func Is404(err error) bool {
	var he *HTTPError
	return errors.As(err, &he) && he.StatusCode == 404
}

// PutObject uploads a small object. For payloads under partSize it runs a
// single PutObject (ETag = md5 base64) after content-length is known.
func (c *Client) PutObject(ctx context.Context, key string, body []byte) error {
	sha := hexSHA256(body)
	req, err := c.newRequest(ctx, http.MethodPut, key, bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return err
	}
	resp, err := c.do(ctx, req, sha)
	if err != nil {
		return err
	}
	defer drainClose(resp)
	if resp.StatusCode != 200 && resp.StatusCode != 201 {
		return &HTTPError{StatusCode: resp.StatusCode, Message: httpStatusText(resp)}
	}
	// Single-part ETag should equal the md5 (base64); catch tampering.
	etag := strings.Trim(resp.Header.Get("ETag"), `"`)
	md5sum := md5.Sum(body)
	if etag != "" && !strings.EqualFold(strings.TrimPrefix(etag, "W/"), base64.StdEncoding.EncodeToString(md5sum[:])) {
		return &HTTPError{StatusCode: resp.StatusCode, Message: "etag mismatch on single-part upload"}
	}
	return nil
}

// GetObject downloads the object or a Range of it into w Streaming.
func (c *Client) GetObject(ctx context.Context, key string, w io.Writer, rangeSpec string) error {
	req, err := c.newRequest(ctx, http.MethodGet, key, nil, 0)
	if err != nil {
		return err
	}
	if rangeSpec != "" {
		req.Header.Set("Range", rangeSpec)
	}
	resp, err := c.do2(ctx, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 && resp.StatusCode != 206 {
		return &HTTPError{StatusCode: resp.StatusCode, Message: httpStatusText(resp)}
	}
	_, err = io.Copy(w, resp.Body)
	return err
}

// GetObjectBytes downloads a whole small object.
func (c *Client) GetObjectBytes(ctx context.Context, key string) ([]byte, error) {
	var buf bytes.Buffer
	if err := c.GetObject(ctx, key, &buf, ""); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// HeadObject checks an object exists.
func (c *Client) HeadObject(ctx context.Context, key string) error {
	req, err := c.newRequest(ctx, http.MethodHead, key, nil, 0)
	if err != nil {
		return err
	}
	resp, err := c.do2(ctx, req)
	if err != nil {
		return err
	}
	defer drainClose(resp)
	if resp.StatusCode == 404 {
		return &HTTPError{StatusCode: 404, Message: "not found"}
	}
	if resp.StatusCode != 200 {
		return &HTTPError{StatusCode: resp.StatusCode, Message: httpStatusText(resp)}
	}
	return nil
}

// DeleteObject removes one object; a 404 counts as success (idempotent).
func (c *Client) DeleteObject(ctx context.Context, key string) error {
	req, err := c.newRequest(ctx, http.MethodDelete, key, nil, 0)
	if err != nil {
		return err
	}
	resp, err := c.do2(ctx, req)
	if err != nil {
		return err
	}
	defer drainClose(resp)
	if resp.StatusCode == 204 || resp.StatusCode == 200 {
		return nil
	}
	// Idempotent: deleting a missing key is OK.
	if resp.StatusCode == 404 {
		return nil
	}
	return &HTTPError{StatusCode: resp.StatusCode, Message: httpStatusText(resp)}
}

// do2 runs the retry loop for requests that never need a re-signable body.
func (c *Client) do2(ctx context.Context, req *http.Request) (*http.Response, error) {
	const maxAttempts = 3
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if err := c.sign(req, ""); err != nil {
			return nil, err
		}
		resp, err := c.rt.RoundTrip(req)
		if err != nil {
			lastErr = err
			if attempt < maxAttempts {
				if !sleep(ctx, backoffFor(attempt)) {
					return nil, ctx.Err()
				}
				continue
			}
			return nil, err
		}
		if resp.StatusCode >= 500 && resp.StatusCode <= 599 {
			drainClose(resp)
			lastErr = &HTTPError{StatusCode: resp.StatusCode, Message: "transient server error"}
			if attempt < maxAttempts {
				if !sleep(ctx, backoffFor(attempt)) {
					return nil, ctx.Err()
				}
				continue
			}
			return nil, lastErr
		}
		return resp, nil
	}
	return nil, lastErr
}

func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

func (c *Client) newRequest(ctx context.Context, method, key string, body io.Reader, knownLen int64) (*http.Request, error) {
	path := "/" + pathEscape(key)
	req, err := http.NewRequestWithContext(ctx, method, c.hoster(path, c.opts.Bucket, key), body)
	if err != nil {
		return nil, err
	}
	if knownLen >= 0 && req.Body != nil {
		req.ContentLength = knownLen
	}
	return req, nil
}

func drainClose(resp *http.Response) {
	if resp == nil || resp.Body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
}

func httpStatusText(resp *http.Response) string {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if len(b) == 0 {
		return resp.Status
	}
	return strings.TrimSpace(string(b))
}

// ----- ListObjectsV2 -----

type listBucketResult struct {
	IsTruncated           bool   `xml:"IsTruncated"`
	NextContinuationToken string `xml:"NextContinuationToken"`
	Contents              []obj  `xml:"Contents"`
}

type obj struct {
	Key          string `xml:"Key"`
	Size         int64  `xml:"Size"`
	LastModified string `xml:"LastModified"`
}

// ListEntry is one listed object.
type ListEntry struct {
	Key          string
	Size         int64
	LastModified time.Time
}

// ListObjects lists objects under prefix, following continuation tokens
// (pagination). Returns all matching objects.
func (c *Client) ListObjects(ctx context.Context, prefix string) ([]ListEntry, error) {
	var out []ListEntry
	token := ""
	for {
		q := url.Values{}
		q.Set("list-type", "2")
		q.Set("prefix", prefix)
		if token != "" {
			q.Set("continuation-token", token)
		}
		req, err := c.newRequestWithQuery(ctx, http.MethodGet, "", q)
		if err != nil {
			return nil, err
		}
		resp, err := c.do2(ctx, req)
		if err != nil {
			return nil, err
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, &HTTPError{StatusCode: resp.StatusCode, Message: strings.TrimSpace(string(body))}
		}
		var lr listBucketResult
		if err := xml.Unmarshal(body, &lr); err != nil {
			return nil, fmt.Errorf("s3: parse list: %w", err)
		}
		for _, o := range lr.Contents {
			lm, _ := time.Parse(time.RFC3339, o.LastModified)
			out = append(out, ListEntry{Key: o.Key, Size: o.Size, LastModified: lm})
		}
		if !lr.IsTruncated {
			break
		}
		token = lr.NextContinuationToken
		if token == "" {
			break
		}
	}
	return out, nil
}

// objectRequest builds a request against the object key with an optional
// query string (subresources such as ?uploads, ?partNumber=N&uploadId=...).
func (c *Client) objectRequest(ctx context.Context, method, key string, q url.Values) (*http.Request, error) {
	path := ""
	if key != "" {
		path = "/" + pathEscape(key)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.hoster(path, c.opts.Bucket, key), nil)
	if err != nil {
		return nil, err
	}
	if len(q) > 0 {
		req.URL.RawQuery = q.Encode()
	}
	return req, nil
}

// newRequestWithQuery is kept for the list call site; it delegates.
func (c *Client) newRequestWithQuery(ctx context.Context, method, key string, q url.Values) (*http.Request, error) {
	return c.objectRequest(ctx, method, key, q)
}
