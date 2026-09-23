// SPDX-License-Identifier: Apache-2.0

package version

import "fmt"

// Version is the semantic version of the build, overridden with -ldflags
// "-X .../internal/version.Version=v0.1.0" at build time.
var Version = "dev"

// Commit is the VCS commit the build was made from ("none" for dev builds).
var Commit = "none"

// Date is the RFC 3339 build timestamp ("unknown" for dev builds).
var Date = "unknown"

// String returns a human-readable version line, e.g.
// "dev (commit none, built unknown)".
func String() string {
	return fmt.Sprintf("%s (commit %s, built %s)", Version, Commit, Date)
}

// Below reports whether the current Version is strictly older than min
// (semver-ish numeric comparison of major.minor.patch; a "dev" build is
// never below a requirement). Non-numeric components are ignored.
func Below(min string) bool {
	if Version == "dev" {
		return false
	}
	cur := numericParts(Version)
	req := numericParts(min)
	for i := 0; i < 3; i++ {
		if cur[i] != req[i] {
			return cur[i] < req[i]
		}
	}
	return false
}

// numericParts splits a version into its first three numeric components
// (missing components count as 0).
func numericParts(v string) [3]int {
	var out [3]int
	n := 0
	for _, r := range v {
		if r >= '0' && r <= '9' {
			out[n] = out[n]*10 + int(r-'0')
		} else if n < 2 {
			n++
		}
	}
	return out
}
