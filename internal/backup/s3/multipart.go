// SPDX-License-Identifier: Apache-2.0

package s3

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// uploader uploads one object in parts to a server cap, streaming each part
// as it is read (bounded memory per part).
type uploader struct {
	c        *Client
	key      string
	uploadID string
	parts    []completedPart
}

type completedPart struct {
	PartNumber int
	ETag       string
}

// BeginMultipartUpload initiates a multipart upload for key.
func (c *Client) BeginMultipartUpload(ctx context.Context, key string) (*uploader, error) {
	q := url.Values{}
	q.Set("uploads", "")
	req, err := c.objectRequest(ctx, http.MethodPost, key, q)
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
	var init struct {
		UploadID string `xml:"UploadId"`
	}
	if err := xml.Unmarshal(body, &init); err != nil {
		return nil, fmt.Errorf("s3: parse InitiateMultipartUpload: %w", err)
	}
	if init.UploadID == "" {
		return nil, fmt.Errorf("s3: initiate returned empty upload id")
	}
	return &uploader{c: c, key: key, uploadID: init.UploadID}, nil
}

// UploadPart streams one part (partNumber 1-based), buffering it to
// compute the SHA256 for signing and the Content-MD5 for integrity.
func (u *uploader) UploadPart(ctx context.Context, partNumber int, r io.Reader) error {
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		return err
	}
	q := url.Values{}
	q.Set("partNumber", fmt.Sprintf("%d", partNumber))
	q.Set("uploadId", u.uploadID)
	req, err := u.c.objectRequest(ctx, http.MethodPut, u.key, q)
	if err != nil {
		return err
	}
	setBody(req, buf.Bytes())
	req.Header.Set("Content-MD5", contentMD5(buf.Bytes()))

	resp, err := u.c.do(ctx, req, hexSHA256(buf.Bytes()))
	if err != nil {
		return err
	}
	defer drainClose(resp)
	if resp.StatusCode != 200 {
		return &HTTPError{StatusCode: resp.StatusCode, Message: httpStatusText(resp)}
	}
	etag := strings.Trim(resp.Header.Get("ETag"), `"`)
	if etag == "" {
		return fmt.Errorf("s3: part %d response missing ETag", partNumber)
	}
	u.parts = append(u.parts, completedPart{PartNumber: partNumber, ETag: etag})
	return nil
}

// Complete finalizes the upload and returns the object ETag.
func (u *uploader) Complete(ctx context.Context) (string, error) {
	sort.Slice(u.parts, func(i, j int) bool { return u.parts[i].PartNumber < u.parts[j].PartNumber })
	bodyXML, err := xml.Marshal(struct {
		XMLName xml.Name        `xml:"CompleteMultipartUpload"`
		Parts   []completedPart `xml:"Part"`
	}{Parts: u.parts})
	if err != nil {
		return "", err
	}
	q := url.Values{}
	q.Set("uploadId", u.uploadID)
	req, err := u.c.objectRequest(ctx, http.MethodPost, u.key, q)
	if err != nil {
		return "", err
	}
	setBody(req, bodyXML)

	resp, err := u.c.do(ctx, req, hexSHA256(bodyXML))
	if err != nil {
		return "", err
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", &HTTPError{StatusCode: resp.StatusCode, Message: strings.TrimSpace(string(body))}
	}
	// S3 can report a failure here with status 200 and an <Error> body.
	var comp struct {
		XMLName xml.Name
		ETag    string `xml:"ETag"`
	}
	if err := xml.Unmarshal(body, &comp); err != nil {
		return "", fmt.Errorf("s3: parse CompleteMultipartUpload: %w", err)
	}
	if comp.XMLName.Local != "CompleteMultipartUploadResult" {
		return "", fmt.Errorf("s3: complete multipart upload: %s", strings.TrimSpace(string(body)))
	}
	return strings.Trim(comp.ETag, `"`), nil
}

// setBody sets a request body that can be sent again on a retry.
func setBody(req *http.Request, body []byte) {
	req.ContentLength = int64(len(body))
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	req.Body, _ = req.GetBody()
}

// Abort cancels an in-progress multipart upload.
func (u *uploader) Abort(ctx context.Context) error {
	q := url.Values{}
	q.Set("uploadId", u.uploadID)
	req, err := u.c.objectRequest(ctx, http.MethodDelete, u.key, q)
	if err != nil {
		return err
	}
	resp, err := u.c.do2(ctx, req)
	if err != nil {
		return err
	}
	drainClose(resp)
	return nil
}

// Count returns the number of completed parts.
func (u *uploader) Count() int { return len(u.parts) }

// UploadStream streams src into key as a multipart upload, respecting the
// configured part size and bandwidth cap: each part is read from a
// rate-limited reader, uploaded, and discarded so memory stays bounded.
// On error the in-progress upload is aborted.
func (c *Client) UploadStream(ctx context.Context, key string, src io.Reader) error {
	up, err := c.BeginMultipartUpload(ctx, key)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = up.Abort(context.WithoutCancel(ctx))
		}
	}()

	partSize := c.opts.partSize()
	limited := src
	if c.opts.BandwidthLimitBytesPerS > 0 {
		limited = newRateReader(ctx, src, c.opts.BandwidthLimitBytesPerS)
	}

	buf := make([]byte, partSize)
	part := 1
	for {
		n, rerr := io.ReadFull(limited, buf)
		if rerr == io.EOF && n == 0 {
			break
		}
		if rerr != nil && rerr != io.ErrUnexpectedEOF {
			return rerr
		}
		if err := up.UploadPart(ctx, part, bytes.NewReader(buf[:n])); err != nil {
			return err
		}
		part++
		if rerr == io.ErrUnexpectedEOF || (rerr != nil && rerr != io.EOF) {
			break
		}
		// A part that exactly filled buf is not the end unless EOF hits.
	}
	// If nothing was written, still finalize a zero-object multipart is not
	// valid; callers never upload empty streams.
	if _, err := up.Complete(ctx); err != nil {
		return err
	}
	ok = true
	return nil
}
