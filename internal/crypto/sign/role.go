// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"fmt"
	"strings"
)

// Role is the permission level of a pinned key (guide §7.3).
type Role int

const (
	// RoleReadOnly permits GET and HEAD only.
	RoleReadOnly Role = iota + 1
	// RoleAdmin permits every method.
	RoleAdmin
)

// String returns the wire spelling of the role.
func (r Role) String() string {
	switch r {
	case RoleReadOnly:
		return "read-only"
	case RoleAdmin:
		return "admin"
	}
	return fmt.Sprintf("Role(%d)", r)
}

// Allows reports whether the role permits method (upper-case).
func (r Role) Allows(method string) bool {
	switch r {
	case RoleAdmin:
		return true
	case RoleReadOnly:
		return method == "GET" || method == "HEAD"
	}
	return false
}

// ParseRole parses the wire spelling: "read-only" or "admin".
func ParseRole(s string) (Role, error) {
	switch strings.ToLower(s) {
	case "read-only":
		return RoleReadOnly, nil
	case "admin":
		return RoleAdmin, nil
	}
	return 0, fmt.Errorf("sign: unknown role %q", s)
}
