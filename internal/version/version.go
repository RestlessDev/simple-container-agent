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
