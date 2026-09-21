// SPDX-License-Identifier: Apache-2.0

package http

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/podman"
)

// defaultExecMaxOutput caps captured output when ExecSpec.MaxOutput is
// zero; the stream is still fully drained so the process never blocks.
const defaultExecMaxOutput = 1 << 20

// Exec runs one command in a running container: create, start (stream),
// then poll inspect for the exit code. On timeout or ctx cancel the
// connection is closed and TimedOut is set; the process may keep
// running.
func (c *Client) Exec(ctx context.Context, id string, s podman.ExecSpec) (podman.ExecResult, error) {
	createBody, err := json.Marshal(map[string]any{
		"AttachStdout": true,
		"AttachStderr": true,
		"Cmd":          s.Cmd,
		"Env":          s.Env,
		"User":         s.User,
		"WorkingDir":   s.WorkingDir,
		"Tty":          false,
	})
	if err != nil {
		return podman.ExecResult{}, err
	}
	var created struct {
		Id string `json:"Id"`
	}
	if err := c.do(ctx, http.MethodPost, c.libpodPath("containers/"+id+"/exec"), nil, createBody, &created); err != nil {
		return podman.ExecResult{}, err
	}
	if created.Id == "" {
		return podman.ExecResult{}, errors.New("podman: exec create returned empty id")
	}
	execID := created.Id

	body, err := c.execStream(ctx, c.libpodPath("exec/"+execID+"/start"), []byte(`{"Detach":false,"Tty":false}`))
	if err != nil {
		return podman.ExecResult{}, err
	}
	defer func() { _ = body.Close() }()

	maxOut := s.MaxOutput
	if maxOut <= 0 {
		maxOut = defaultExecMaxOutput
	}
	var stdout, stderr bytes.Buffer
	truncated := false
	emit := func(stream string, chunk []byte) {
		var buf *bytes.Buffer
		switch stream {
		case "stdout":
			buf = &stdout
		case "stderr":
			buf = &stderr
		default:
			return
		}
		if buf.Len() >= maxOut {
			truncated = true
			return
		}
		room := maxOut - buf.Len()
		if len(chunk) > room {
			buf.Write(chunk[:room])
			truncated = true
		} else {
			buf.Write(chunk)
		}
	}

	// Read the stream in a goroutine so timeout/cancel can close the
	// connection and unblock the read.
	done := make(chan error, 1)
	go func() {
		br := bufio.NewReader(body)
		first, perr := br.Peek(1)
		if perr != nil {
			done <- perr
			return
		}
		if first[0] <= 2 {
			done <- demux(br, emit)
			return
		}
		// Raw fallback (TTY): the whole body is stdout.
		buf := make([]byte, 32<<10)
		for {
			n, rerr := br.Read(buf)
			if n > 0 {
				emit("stdout", buf[:n])
			}
			if rerr != nil {
				done <- rerr
				return
			}
		}
	}()

	var timeoutCh <-chan time.Time
	if s.Timeout > 0 {
		timeoutCh = c.clk.After(s.Timeout)
	}
	timedOut := false
	select {
	case <-ctx.Done():
		timedOut = true
	case <-timeoutCh:
		timedOut = true
	case <-done:
		// Stream ended (possibly truncated); the output is what we have.
	}
	if timedOut {
		_ = body.Close()
		<-done // wait for the reader to unblock
		return podman.ExecResult{TimedOut: true, Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), Truncated: truncated}, nil
	}

	// Stream ended: poll inspect for the exit code (up to 5 s).
	deadline := c.clk.Now().Add(5 * time.Second)
	for {
		var insp struct {
			ExitCode int  `json:"ExitCode"`
			Running  bool `json:"Running"`
		}
		if err := c.do(ctx, http.MethodGet, c.libpodPath("exec/"+execID+"/json"), nil, nil, &insp); err != nil {
			return podman.ExecResult{}, err
		}
		if !insp.Running {
			return podman.ExecResult{ExitCode: insp.ExitCode, Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), Truncated: truncated}, nil
		}
		if c.clk.Now().After(deadline) {
			break
		}
		select {
		case <-c.clk.After(100 * time.Millisecond):
		case <-ctx.Done():
			return podman.ExecResult{TimedOut: true, Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), Truncated: truncated}, nil
		}
	}
	return podman.ExecResult{Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), Truncated: truncated}, nil
}

// execStream opens the exec start stream. Go's http.Client handles both
// a plain 200 (multiplexed body) and a 101 Switching Protocols upgrade
// (readWriteCloserBody). If the plain path fails, fall back to a raw
// connection to the unix socket.
func (c *Client) execStream(ctx context.Context, path string, body []byte) (io.ReadCloser, error) {
	resp, err := c.doStream(ctx, http.MethodPost, path, nil, body, nil)
	if err != nil {
		if c.socket == "" {
			return nil, err
		}
		return c.rawExecStream(ctx, path, body)
	}
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		return nil, mapError(resp.StatusCode, b)
	}
	return resp.Body, nil
}

// rawExecStream dials the unix socket directly and writes the request
// by hand, so an upgraded (101) connection can be read as a raw stream.
func (c *Client) rawExecStream(ctx context.Context, path string, body []byte) (io.ReadCloser, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", c.socket)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "tcp")
	req.Host = "d"
	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = conn.Close()
		return nil, mapError(resp.StatusCode, b)
	}
	// ReadResponse gives 101 responses a NoBody (1xx bodies are not
	// allowed per RFC 7230), so read the stream from the buffered
	// reader, which preserves any bytes buffered past the response head.
	return &rawStream{conn: conn, br: br}, nil
}

// rawStream reads the upgraded stream from the buffered reader and
// closes the underlying connection.
type rawStream struct {
	conn net.Conn
	br   *bufio.Reader
}

func (r *rawStream) Read(p []byte) (int, error) { return r.br.Read(p) }
func (r *rawStream) Close() error               { return r.conn.Close() }
