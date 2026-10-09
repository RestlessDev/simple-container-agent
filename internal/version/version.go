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

// Short returns the bare semantic version used on the wire ("0.1.0" for
// a v0.1.0 build; "dev" for a dev build), as in the guide's examples.
func Short() string {
	v := Version
	for len(v) > 0 && (v[0] == 'v' || v[0] == 'V') {
		v = v[1:]
	}
	return v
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
	// A leading "v" (release tags are v0.1.0) is not a separator.
	for len(v) > 0 && (v[0] == 'v' || v[0] == 'V') {
		v = v[1:]
	}
	for _, r := range v {
		if r >= '0' && r <= '9' {
			out[n] = out[n]*10 + int(r-'0')
		} else if n < 2 {
			n++
		}
	}
	return out
}

// Compare orders two semver-ish strings: the first three numeric segments
// (before any prerelease "-") are compared as integers, then any prerelease
// tags are compared (1.0.0-rc.1 < 1.0.0). It returns -1, 0 or +1.
func Compare(a, b string) int {
	// The prerelease split is done before numeric parsing so that digits
	// after '-' (e.g. "rc.1") never leak into the numeric core.
	coreA, preA := splitCore(a)
	coreB, preB := splitCore(b)
	if n := compareNumericParts(numericParts(coreA), numericParts(coreB)); n != 0 {
		return n
	}
	// Same numeric core: no prerelease beats a prerelease; otherwise order
	// the prerelease tags (numeric ids numerically, then lexically).
	switch {
	case preA == "" && preB == "":
		return 0
	case preA == "":
		return 1
	case preB == "":
		return -1
	}
	return comparePre(preA, preB)
}

// splitCore splits "1.0.0-rc.1" into ("1.0.0", "rc.1").
func splitCore(v string) (string, string) {
	for i, r := range v {
		if r == '-' {
			return v[:i], v[i+1:]
		}
	}
	return v, ""
}

func compareNumericParts(a, b [3]int) int {
	for i := 0; i < 3; i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// comparePre orders two prerelease tags: dot-separated identifiers compare
// numerically when both are numeric, else lexically, and a longer set beats
// a shorter prefix (1.0.0-alpha.1 > 1.0.0-alpha).
func comparePre(a, b string) int {
	as := splitIdentifiers(a)
	bs := splitIdentifiers(b)
	for i := 0; ; i++ {
		if i >= len(as) || i >= len(bs) {
			if len(as) == len(bs) {
				return 0
			}
			if i >= len(as) {
				return -1
			}
			return 1
		}
		ai, aNum := num(as[i])
		bi, bNum := num(bs[i])
		if aNum && bNum {
			if ai != bi {
				if ai < bi {
					return -1
				}
				return 1
			}
			continue
		}
		if as[i] != bs[i] {
			if as[i] < bs[i] {
				return -1
			}
			return 1
		}
	}
}

func splitIdentifiers(s string) []string {
	out := []string{}
	cur := ""
	for _, r := range s {
		if r == '.' {
			out = append(out, cur)
			cur = ""
			continue
		}
		cur += string(r)
	}
	if cur != "" {
		out = append(out, cur)
	} else if len(out) == 0 {
		out = append(out, "")
	}
	return out
}

func num(s string) (int, bool) {
	if s == "" {
		return 0, false
	}
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, false
		}
		n = n*10 + int(r-'0')
	}
	return n, true
}

// Below reports whether the current Version is strictly older than min
