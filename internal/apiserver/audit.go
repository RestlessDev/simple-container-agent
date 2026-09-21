// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
)

// AuditEntry is one audit record: a state-changing request and its
// outcome. It deliberately carries no body and no headers.
type AuditEntry struct {
	TS         time.Time `json:"ts"`
	RequestID  string    `json:"request_id"`
	KeyID      string    `json:"key_id"`
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	Deployment string    `json:"deployment"`
	Status     int       `json:"status"`
	DurationMS int64     `json:"duration_ms"`
	Remote     string    `json:"remote"`
}

// AuditSink receives audit entries. Implementations must be safe for
// concurrent use.
type AuditSink interface {
	Write(AuditEntry) error
}

// FileAuditSink appends one JSON line per entry to path (created 0600)
// and rotates audit.log -> audit.log.1..keep when the file would exceed
// maxBytes.
type FileAuditSink struct {
	path     string
	maxBytes int64
	keep     int
	clk      sys.Clock

	mu sync.Mutex
}

// NewFileAuditSink opens (creating if needed) the audit log at path with
// mode 0600.
func NewFileAuditSink(path string, maxBytes int64, keep int, clk sys.Clock) (*FileAuditSink, error) {
	if maxBytes < 1 {
		return nil, fmt.Errorf("audit: maxBytes must be positive")
	}
	if keep < 1 {
		return nil, fmt.Errorf("audit: keep must be positive")
	}
	// #nosec G304 -- path is the fixed audit-log path from the caller.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return &FileAuditSink{path: path, maxBytes: maxBytes, keep: keep, clk: clk}, nil
}

// Write appends one JSON line for e, rotating first if needed.
func (s *FileAuditSink) Write(e AuditEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	fi, err := os.Stat(s.path)
	if err != nil {
		return err
	}
	if fi.Size()+int64(len(line)) > s.maxBytes {
		if err := s.rotate(); err != nil {
			return err
		}
	}
	// #nosec G304 -- path is the fixed audit-log path from the caller.
	f, err := os.OpenFile(s.path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	_, err = f.Write(line)
	return err
}

// rotate shifts audit.log -> audit.log.1 -> ... -> audit.log.keep and
// starts a fresh audit.log)Skip.
func (s *FileAuditSink) rotate() error {
	_ = os.Remove(fmt.Sprintf("%s.%d", s.path, s.keep))
	for i := s.keep - 1; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", s.path, i)
		if _, err := os.Stat(src); err == nil {
			if err := os.Rename(src, fmt.Sprintf("%s.%d", s.path, i+1)); err != nil {
				return err
			}
		}
	}
	if err := os.Rename(s.path, s.path+".1"); err != nil {
		return err
	}
	// #nosec G304 -- path is the fixed audit-log path from the caller.
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

// auditMW writes one AuditEntry per state-changing request and emits a
// slog record. It wraps outside the idempotency middleware, so replays
// are audited too, with the replayed status. A sink error is logged and
// never fails the request.
func auditMW(sink AuditSink, clk sys.Clock) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !isMutating(r.Method) {
				next.ServeHTTP(w, r)
				return
			}
			start := clk.Now()
			rec := &auditRecorder{ResponseWriter: w}
			next.ServeHTTP(rec, r)
			if rec.status == 0 {
				rec.status = http.StatusOK
			}
			p, _ := PrincipalFrom(r.Context())
			entry := AuditEntry{
				TS:         start,
				RequestID:  RequestID(r.Context()),
				KeyID:      p.KeyID,
				Method:     r.Method,
				Path:       r.URL.Path,
				Deployment: deploymentFromPath(r.URL.Path),
				Status:     rec.status,
				DurationMS: clk.Now().Sub(start).Milliseconds(),
				Remote:     r.RemoteAddr,
			}
			if err := sink.Write(entry); err != nil {
				if logger := LoggerFrom(r.Context()); logger != nil {
					logger.Error("audit write failed",
						"request_id", entry.RequestID,
						"err", err,
					)
				}
			}
			if logger := LoggerFrom(r.Context()); logger != nil {
				logger.Info("audit",
					"request_id", entry.RequestID,
					"key_id", entry.KeyID,
					"method", entry.Method,
					"path", entry.Path,
					"deployment", entry.Deployment,
					"status", entry.Status,
					"duration_ms", entry.DurationMS,
					"remote", entry.Remote,
				)
			}
		})
	}
}

// deploymentFromPath extracts the deployment id from a
// /v1/deployments/{id}[/...] path, or "".
func deploymentFromPath(path string) string {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) >= 3 && parts[0] == "v1" && parts[1] == "deployments" {
		return parts[2]
	}
	return ""
}

// auditRecorder captures the status code while passing everything through.
type auditRecorder struct {
	http.ResponseWriter
	status int
}

func (r *auditRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *auditRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

func (r *auditRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
