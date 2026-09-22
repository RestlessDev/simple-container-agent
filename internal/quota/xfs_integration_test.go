// SPDX-License-Identifier: Apache-2.0

//go:build integration

package quota

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
)

// integrationMount returns the XFS data-disk mount to test against,
// skipping the test when it is unavailable or lacks prjquota.
func integrationMount(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root (xfs_quota -x)")
	}
	mnt := os.Getenv("SCA_QUOTA_MOUNT")
	if mnt == "" {
		mnt = "/var/lib/scagent"
	}
	x := NewXFS(sys.NewExecRunner(), NewFakeProjectStore(), mnt, 50000)
	ok, why := x.Supported(context.Background())
	if !ok {
		t.Skipf("mount %s not usable for quotas: %s", mnt, why)
	}
	return mnt
}

// TestXFSQuotaEnforced applies a 10 MiB quota to a fresh directory and
// verifies that writing 20 MiB fails with ENOSPC/EDQUOT.
func TestXFSQuotaEnforced(t *testing.T) {
	mnt := integrationMount(t)
	dir, err := os.MkdirTemp(mnt, "quota-enforce-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	x := NewXFS(sys.NewExecRunner(), NewFakeProjectStore(), mnt, 50000)
	if err := x.Apply(context.Background(), "it-enforce", []string{dir}, 10*1024*1024); err != nil {
		t.Fatal(err)
	}
	// 20 MiB of zeros must exceed the 10 MiB hard limit.
	cmd := exec.Command("dd", "if=/dev/zero", "of="+filepath.Join(dir, "big"), "bs=1M", "count=20", "oflag=direct")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("dd 20 MiB into a 10 MiB quota succeeded; quota not enforced")
	}
	if !strings.Contains(string(out), "No space left") && !strings.Contains(string(out), "Disk quota exceeded") {
		t.Fatalf("dd failed with unexpected error: %v: %s", err, out)
	}
}

// TestUsageMatchesDu applies a quota, writes files, and checks that
// Usage agrees with du -sb.
func TestUsageMatchesDu(t *testing.T) {
	mnt := integrationMount(t)
	dir, err := os.MkdirTemp(mnt, "quota-usage-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	x := NewXFS(sys.NewExecRunner(), NewFakeProjectStore(), mnt, 50000)
	if err := x.Apply(context.Background(), "it-usage", []string{dir}, 100*1024*1024); err != nil {
		t.Fatal(err)
	}
	payload := strings.Repeat("x", 4096)
	for i := 0; i < 20; i++ {
		if err := os.WriteFile(filepath.Join(dir, "f"+string(rune('a'+i))), []byte(payload), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	used, err := x.Usage(context.Background(), "it-usage")
	if err != nil {
		t.Fatal(err)
	}
	du, err := exec.Command("du", "-sb", dir).Output()
	if err != nil {
		t.Fatal(err)
	}
	want, err := strconv.ParseInt(strings.Fields(string(du))[0], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	// Usage is block-rounded; allow a small slack.
	if used < want || used > want+4096*20 {
		t.Fatalf("Usage = %d, du = %d", used, want)
	}
}
