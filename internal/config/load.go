// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"io"
	"os"
	"strconv"

	"gopkg.in/yaml.v3"
)

// Load reads the config file at path, applies SCA_* environment overrides,
// and validates the result. A missing or empty file yields Default().
// Unknown keys are errors (typos must not be silently ignored).
func Load(path string, env func(string) string) (*Config, error) {
	cfg := Default()
	// #nosec G304 -- path is the fixed config path from the command line.
	f, err := os.Open(path)
	switch {
	case err == nil:
		dec := yaml.NewDecoder(f)
		dec.KnownFields(true)
		if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
			_ = f.Close()
			return nil, err
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
	case errors.Is(err, os.ErrNotExist):
		// Missing file => defaults.
	default:
		return nil, err
	}
	if err := applyEnv(&cfg, env); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// applyEnv applies the SCA_* environment overrides. Only the documented
// variables are honored; empty values are ignored, invalid integers are
// ignored (the default stays).
func applyEnv(c *Config, env func(string) string) error {
	if v := env("SCA_DATA_DIR"); v != "" {
		c.Agent.DataDir = v
	}
	if v := env("SCA_CONFIG_DIR"); v != "" {
		c.Agent.ConfigDir = v
	}
	if v := env("SCA_PODMAN_SOCKET"); v != "" {
		c.Podman.Socket = v
	}
	if v := env("SCA_API_PORT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			c.Agent.APIPort = n
		}
	}
	if v := env("SCA_WG_PORT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			c.Wireguard.ListenPort = n
		}
	}
	if v := env("SCA_DATA_PATH"); v != "" {
		c.Wireguard.DataPath = v
	}
	if v := env("SCA_LOG_LEVEL"); v != "" {
		c.LogLevel = v
	}
	return nil
}

// MarshalYAML renders the config back to YAML (used by the round-trip test
// to catch tag typos).
func (c *Config) MarshalYAML() ([]byte, error) {
	return yaml.Marshal(c)
}
