// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestErrorCodes_MatchAPIContract parses the "Canonical error codes"
// section of docs/sprints/00001-initial-implementation/API-CONTRACT.md and
// checks ErrorCodes matches it exactly, in order. The contract lives in the
// separate simple-container-agent-docs repo; the test skips when it is not
// checked out at the expected relative path.
func TestErrorCodes_MatchAPIContract(t *testing.T) {
	b, err := os.ReadFile("../../../docs/sprints/00001-initial-implementation/API-CONTRACT.md")
	if err != nil {
		t.Skipf("API-CONTRACT.md not available (docs repo not checked out): %v", err)
	}
	var line string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, "`invalid_body`") {
			line = l
			break
		}
	}
	if line == "" {
		t.Fatal("no error-codes line in API-CONTRACT.md")
	}
	re := regexp.MustCompile("`([a-z_]+)`")
	matches := re.FindAllStringSubmatch(line, -1)
	want := make([]string, 0, len(matches))
	for _, m := range matches {
		want = append(want, m[1])
	}
	if len(want) != len(ErrorCodes) {
		t.Fatalf("ErrorCodes has %d entries, API-CONTRACT.md lists %d", len(ErrorCodes), len(want))
	}
	for i := range want {
		if ErrorCodes[i] != want[i] {
			t.Errorf("ErrorCodes[%d] = %q, want %q", i, ErrorCodes[i], want[i])
		}
	}
}
