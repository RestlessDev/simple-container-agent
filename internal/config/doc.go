// SPDX-License-Identifier: Apache-2.0

// Package config loads and validates the agent's local configuration
// (/etc/scagent/config.yaml). Local config holds the non-overridable safety
// rails; the control plane can never change these values.
package config
