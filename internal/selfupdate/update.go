// SPDX-License-Identifier: Apache-2.0

// Package selfupdate downloads, verifies and installs a new agent version
// and rolls back one that does not start.
package selfupdate

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/version"
)

// AllowedHosts are the URL hosts an upgrade download may come from unless
// the operator overrides them (guide §18.1).
var AllowedHosts = []string{"github.com", "githubusercontent.com"}

// Request is a validated upgrade request (guide §10.7).
type Request struct {
	Version        string
	URL            string
	SHA256         string // hex
	Signature      string // base64 of the Ed25519 signature
	AllowDowngrade bool
}

// Result reports a completed (or rolled-back) upgrade.
type Result struct {
	From       string `json:"from"`
	To         string `json:"to"`
	RolledBack bool   `json:"rolled_back,omitempty"`
}

// ErrInvalidRequest carries the offending parameter for a 400.
type ErrInvalidRequest struct {
	Parameter string
	Reason    string
}

func (e *ErrInvalidRequest) Error() string {
	return "selfupdate: " + e.Parameter + ": " + e.Reason
}

var ErrInProgress = errors.New("selfupdate: an upgrade is already in progress")

// Runner is the agent-side surface the self-update flow drives.
type Runner interface {
	CurrentVersion() string
	SetDraining(ctx context.Context, draining bool) error
	InFlightOps(ctx context.Context) (int, error)
	Restart(ctx context.Context) error
	Health(ctx context.Context) bool
}

// Updater orchestrates a self-update (guide §18.1). All side effects go
// through seams so tests use fakes.
type Updater struct {
	Runner Runner

	// Run executes commands (scagent.new ...). Defaults to sys.ExecRunner.
	Run func(ctx context.Context, c sys.Cmd) (sys.Result, error)
	// BinDir / Bin is where the agent binary lives (/usr/local/bin/scagent).
	BinDir, Bin string
	// StagingDir is a writable scratch dir (/var/tmp/scagent).
	StagingDir string
	// HTTP is the download client. nil builds a pinned-host one.
	HTTP *http.Client
	// AllowedHosts overrides the redirect/download allowance.
	AllowedHosts []string
	// AllowInsecureEndpoint relaxes the https-only requirement (test
	// servers / local mirrors). Defaults false; never enable in production.
	AllowInsecureEndpoint bool
	// ExtraKeys are additional release public keys (config-approved).
	ExtraKeys [][]byte
	// WaitInFlightTimeout (default 60s).
	WaitInFlightTimeout time.Duration
	// RestartAfterSwap, when false, skips the restart (tests).
	RestartAfterSwap bool
	// RestartFn overrides the restart call (tests).
	RestartFn func(ctx context.Context) error
	// OnSwapped is called once the new binary is in place, before the
	// drain and the restart. The restart kills this process, so anything
	// its successor must know has to be recorded here.
	OnSwapped func() error
	// OnRollback is called after a rollback restores the previous binary.
	OnRollback func()
}

// Validate checks the request fields synchronously (guide §10.7). It does
// not touch the network and returns ErrInvalidRequest.
func (u *Updater) Validate(req Request) error {
	if err := validateVersion(req.Version); err != nil {
		return &ErrInvalidRequest{Parameter: "version", Reason: err.Error()}
	}
	if err := validateURL(req.URL, u.allowedHosts(), nil, u.AllowInsecureEndpoint); err != nil {
		return &ErrInvalidRequest{Parameter: "url", Reason: err.Error()}
	}
	if err := validateSHA256(req.SHA256); err != nil {
		return &ErrInvalidRequest{Parameter: "sha256", Reason: err.Error()}
	}
	if err := u.checkDirection(req.Version, req.AllowDowngrade); err != nil {
		return &ErrInvalidRequest{Parameter: "version", Reason: err.Error()}
	}
	return nil
}

func validateVersion(v string) error {
	if v == "" {
		return errors.New("must be a semantic version")
	}
	trimmed := strings.TrimPrefix(v, "v")
	hasDigit := false
	for _, r := range trimmed {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case r == '.' || r == '-' || r == '+':
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_':
		default:
			return errors.New("invalid characters in version")
		}
	}
	if !hasDigit {
		return errors.New("has no numeric version")
	}
	return nil
}

func validateSHA256(s string) error {
	if len(s) != 64 {
		return errors.New("must be 64 hex characters")
	}
	if s != strings.ToLower(s) {
		return errors.New("must be lowercase hex")
	}
	if _, err := hex.DecodeString(s); err != nil {
		return errors.New("not valid hex")
	}
	return nil
}

func validateURL(raw string, allowedHosts, allowedPrefixes []string, allowInsecure bool) error {
	u2, err := neturl.Parse(raw)
	if err != nil {
		return err
	}
	if u2.Scheme != "https" && !allowInsecure {
		return errors.New("must be https")
	}
	if u2.Scheme != "https" && u2.Scheme != "http" {
		return errors.New("unsupported url scheme")
	}
	if !hostAllowed(strings.ToLower(u2.Hostname()), allowedHosts, allowedPrefixes) {
		return fmt.Errorf("host %q is not an allowed download host", u2.Hostname())
	}
	return nil
}

func hostAllowed(host string, allowedHosts, allowedPrefixes []string) bool {
	if len(allowedHosts) == 0 {
		allowedHosts = AllowedHosts
	}
	for _, h := range allowedHosts {
		if host == h || strings.HasSuffix(host, "."+h) {
			return true
		}
	}
	for _, p := range allowedPrefixes {
		ph := strings.TrimPrefix(strings.ToLower(p), "https://")
		if ph != "" && strings.HasSuffix(host, ph) {
			return true
		}
	}
	return false
}

func (u *Updater) allowedHosts() []string {
	if len(u.AllowedHosts) > 0 {
		return u.AllowedHosts
	}
	return AllowedHosts
}

func (u *Updater) checkDirection(to string, allowDowngrade bool) error {
	from := u.Runner.CurrentVersion()
	if from == "" || from == "dev" {
		return nil
	}
	if version.Compare(to, from) == 0 {
		return nil
	}
	if version.Compare(to, from) < 0 {
		if !allowDowngrade {
			return fmt.Errorf("refusing downgrade from %s to %s", from, to)
		}
		return nil
	}
	if majorOf(to) > majorOf(from) {
		return fmt.Errorf("refusing major-version jump %s → %s", from, to)
	}
	return nil
}

func majorOf(v string) int {
	core, _ := splitVersionCore(v)
	var maj int
	for _, r := range core {
		if r >= '0' && r <= '9' {
			maj = maj*10 + int(r-'0')
		} else {
			break
		}
	}
	return maj
}

func splitVersionCore(v string) (string, string) {
	v = strings.TrimPrefix(v, "v")
	for i, r := range v {
		if r == '-' || r == '+' {
			return v[:i], v[i+1:]
		}
	}
	return v, ""
}

// httpClient returns a client that refuses redirects to disallowed hosts.
func (u *Updater) httpClient() *http.Client {
	if u.HTTP != nil {
		return u.HTTP
	}
	return &http.Client{
		Timeout: 2 * time.Minute,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !hostAllowed(strings.ToLower(req.URL.Hostname()), u.allowedHosts(), nil) {
				return fmt.Errorf("redirect to disallowed host %q", req.URL.Hostname())
			}
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
}

// VerifySignature checks the release signature over the request with the
// embedded + operator keys, before any download.
func (u *Updater) VerifySignature(req Request) error {
	pubs := []ed25519.PublicKey{ReleasePublicKey()}
	for _, k := range u.ExtraKeys {
		if len(k) == ed25519.PublicKeySize {
			pubs = append(pubs, ed25519.PublicKey(k))
		}
	}
	if err := VerifyReleaseSignature(pubs, req.Version, req.SHA256, req.Signature); err != nil {
		return fmt.Errorf("selfupdate: %w", err)
	}
	return nil
}

// Update runs the full self-update flow (guide §18.1): verify signature →
// download → verify checksum → test new binary → atomic swap → drain →
// restart. The watchdog owns the healthy-wait / rollback.
func (u *Updater) Update(ctx context.Context, req Request) (*Result, error) {
	if err := u.Validate(req); err != nil {
		return nil, err
	}
	if err := u.VerifySignature(req); err != nil {
		return nil, err
	}
	from := u.Runner.CurrentVersion()

	dstDir := u.staging()
	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		return nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dstDir) }

	targz := filepath.Join(dstDir, "scagent-"+req.Version+".tar.gz")
	if err := u.downloadFile(ctx, req.URL, targz); err != nil {
		cleanup()
		return nil, fmt.Errorf("selfupdate: download: %w", err)
	}
	if sum, err := fileSHA256(targz); err != nil {
		cleanup()
		return nil, err
	} else if sum != req.SHA256 {
		cleanup()
		return nil, fmt.Errorf("selfupdate: sha256 mismatch: got %s want %s", sum, req.SHA256)
	}

	newBin := filepath.Join(dstDir, "scagent.new")
	if err := extractBin(targz, newBin); err != nil {
		cleanup()
		return nil, fmt.Errorf("selfupdate: extract: %w", err)
	}
	_ = os.Chmod(newBin, 0o755)

	if err := u.testNewBinary(ctx, newBin); err != nil {
		cleanup()
		return nil, fmt.Errorf("selfupdate: new binary failed self-test: %w", err)
	}

	binPath := u.binPath()
	if err := atomicSwap(newBin, binPath); err != nil {
		cleanup()
		return nil, fmt.Errorf("selfupdate: swap: %w", err)
	}

	// Nothing in the staging dir is needed any more, and the restart below
	// may end this process.
	cleanup()

	// undo puts the old binary back and lets this process carry on.
	undo := func(stage string, err error) error {
		_ = u.Runner.SetDraining(ctx, false)
		if rerr := u.restorePrev(binPath); rerr != nil {
			return fmt.Errorf("selfupdate: %s: %w (restoring the previous binary: %v)", stage, err, rerr)
		}
		return fmt.Errorf("selfupdate: %s: %w", stage, err)
	}
	if u.OnSwapped != nil {
		if err := u.OnSwapped(); err != nil {
			return nil, undo("record swap", err)
		}
	}
	if err := u.drainAndWait(ctx); err != nil {
		return nil, undo("drain", err)
	}
	if u.RestartAfterSwap || u.RestartFn != nil {
		if err := u.restart(ctx); err != nil {
			return nil, undo("restart", err)
		}
	}
	return &Result{From: from, To: req.Version}, nil
}

func (u *Updater) staging() string {
	if u.StagingDir != "" {
		return u.StagingDir
	}
	return "/var/tmp/scagent"
}

func (u *Updater) binPath() string {
	if u.Bin != "" {
		return u.Bin
	}
	dir := u.BinDir
	if dir == "" {
		dir = "/usr/local/bin"
	}
	return filepath.Join(dir, "scagent")
}

func (u *Updater) run(ctx context.Context, c sys.Cmd) (sys.Result, error) {
	if u.Run != nil {
		return u.Run(ctx, c)
	}
	return sys.NewExecRunner().Run(ctx, c)
}

func (u *Updater) testNewBinary(ctx context.Context, bin string) error {
	for _, args := range [][]string{{"version"}, {"config", "check"}} {
		res, err := u.run(ctx, sys.Cmd{Name: bin, Args: args})
		if err != nil {
			return err
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("%s %s: exit %d: %s", bin, strings.Join(args, " "), res.ExitCode, strings.TrimSpace(string(res.Stderr)))
		}
	}
	return nil
}

func (u *Updater) drainAndWait(ctx context.Context) error {
	if err := u.Runner.SetDraining(ctx, true); err != nil {
		return err
	}
	deadline := time.Now().Add(u.waitInFlightTimeout())
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		n, err := u.Runner.InFlightOps(ctx)
		if err == nil && n == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("timed out waiting for in-flight operations")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

func (u *Updater) waitInFlightTimeout() time.Duration {
	if u.WaitInFlightTimeout > 0 {
		return u.WaitInFlightTimeout
	}
	return 60 * time.Second
}

func (u *Updater) restart(ctx context.Context) error {
	if u.RestartFn != nil {
		return u.RestartFn(ctx)
	}
	if u.Runner != nil {
		return u.Runner.Restart(ctx)
	}
	return errors.New("selfupdate: no restart mechanism")
}

// restorePrev rolls the binary back to scagent.prev.
func (u *Updater) restorePrev(binPath string) error {
	prev := binPath + ".prev"
	if _, err := os.Stat(prev); err != nil {
		return err
	}
	if err := os.Rename(prev, binPath); err != nil {
		return err
	}
	_ = os.Chmod(binPath, 0o755)
	if u.OnRollback != nil {
		u.OnRollback()
	}
	return nil
}

func (u *Updater) downloadFile(ctx context.Context, url, dst string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := u.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(f, resp.Body)
	return err
}

// atomicSwap installs newPath as binPath, keeping the old binary as
// binPath+".prev". newPath may be on another filesystem or mount (the
// staging dir is the unit's private /var/tmp), where a rename would fail
// with EXDEV, so it is first copied next to binPath.
func atomicSwap(newPath, binPath string) error {
	next := binPath + ".new"
	if err := copyBinary(newPath, next); err != nil {
		_ = os.Remove(next)
		return err
	}
	prev := binPath + ".prev"
	hadOld := true
	if err := os.Rename(binPath, prev); errors.Is(err, os.ErrNotExist) {
		hadOld = false
	} else if err != nil {
		_ = os.Remove(next)
		return err
	}
	if err := os.Rename(next, binPath); err != nil {
		if hadOld {
			_ = os.Rename(prev, binPath)
		}
		_ = os.Remove(next)
		return err
	}
	return nil
}

// copyBinary copies src to dst (0755) and syncs it to disk.
func copyBinary(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	// A leftover from an interrupted swap must not lend its mode or inode.
	if err := os.Remove(dst); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// #nosec G302 -- the agent binary must be executable.
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Chmod(0o755); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// extractBin finds and writes the scagent binary inside the tar.gz to dst.
func extractBin(targz, dst string) error {
	f, err := os.Open(targz)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if isScagentBinary(hdr.Name) {
			out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
			if err != nil {
				return err
			}
			_, cerr := io.Copy(out, tr)
			_ = out.Close()
			if cerr != nil {
				return cerr
			}
			return nil
		}
	}
	return errors.New("selfupdate: no scagent binary in tarball")
}

func isScagentBinary(name string) bool {
	base := filepath.Base(name)
	return base == "scagent" || strings.HasPrefix(base, "scagent_") || strings.HasPrefix(base, "scagent.")
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
