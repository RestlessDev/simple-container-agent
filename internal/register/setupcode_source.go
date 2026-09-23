// SPDX-License-Identifier: Apache-2.0

package register

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/RestlessDev/simple-container-agent/code/internal/secret"
	"github.com/RestlessDev/simple-container-agent/code/internal/version"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// SetupCodeFile is the installer/cloud-init drop-in location.
const SetupCodeFile = "/etc/scagent/setup-code"

// Flags are the `scagent register` command-line inputs.
type Flags struct {
	CPURL           string
	Token           secret.String
	Pin             string
	SetupCode       string
	AllowInsecureCP bool
}

// Input is the resolved registration input (guide §5.1).
type Input struct {
	CPURL   string
	Token   secret.String
	Pin     string
	Labels  map[string]string
	MinVer  string
	DevMode bool // --allow-insecure-cp: http:// CP accepted with a loud warning
}

// FS is the filesystem surface ResolveInput needs (tests use a fake).
type FS interface {
	ReadFile(path string) ([]byte, error)
	Stat(path string) (fs.FileInfo, error)
	Remove(path string) error
	WriteFile(path string, data []byte, perm os.FileMode) error
}

// OSFS is the real filesystem.
type OSFS struct{}

// ReadFile implements FS.
func (OSFS) ReadFile(path string) ([]byte, error) { return os.ReadFile(path) }

// Stat implements FS.
func (OSFS) Stat(path string) (fs.FileInfo, error) { return os.Stat(path) }

// Remove implements FS.
func (OSFS) Remove(path string) error { return os.Remove(path) }

// WriteFile implements FS.
func (OSFS) WriteFile(path string, data []byte, perm os.FileMode) error {
	return os.WriteFile(path, data, perm)
}

// ResolveInput resolves the registration input from flags, the
// SCA_SETUP_CODE environment variable)Skip, or the setup-code file, in
// that order of precedence. --cp-url/--token and --setup-code are
// mutually exclusive. The setup-code file must be mode 0600 (a group or
// world-readable file is refused).
func ResolveInput(flags Flags, env func(string) string, fsys FS) (Input, error) {
	if flags.CPURL != "" && flags.SetupCode != "" {
		return Input{}, errors.New("register: --cp-url/--token and --setup-code are mutually exclusive")
	}
	if flags.CPURL != "" {
		if flags.Token == "" {
			return Input{}, errors.New("register: --token is required with --cp-url")
		}
		return Input{CPURL: flags.CPURL, Token: flags.Token, Pin: flags.Pin, DevMode: flags.AllowInsecureCP}, nil
	}
	code := flags.SetupCode
	if code == "" {
		code = env("SCA_SETUP_CODE")
	}
	if code == "" {
		var err error
		code, err = readSetupCodeFile(fsys)
		if err != nil {
			return Input{}, err
		}
	}
	if code == "" {
		return Input{}, errors.New("register: no setup code: pass --setup-code, set SCA_SETUP_CODE, or drop a file at " + SetupCodeFile)
	}
	sc, err := apitypes.DecodeSetupCode(code)
	if err != nil {
		return Input{}, err
	}
	if err := sc.Validate(); err != nil {
		return Input{}, err
	}
	if sc.MinVersion != "" && version.Below(sc.MinVersion) {
		return Input{}, fmt.Errorf("register: agent version %s is older than the required %s (agent_too_old)", version.String(), sc.MinVersion)
	}
	pin := sc.Pin
	if flags.Pin != "" {
		pin = flags.Pin
	}
	return Input{
		CPURL:   sc.URL,
		Token:   secret.String(sc.Token),
		Pin:     pin,
		Labels:  sc.Labels,
		MinVer:  sc.MinVersion,
		DevMode: flags.AllowInsecureCP,
	}, nil
}

// readSetupCodeFile reads the setup-code file, refusing one that is not
// mode 0600.
func readSetupCodeFile(fsys FS) (string, error) {
	info, err := fsys.Stat(SetupCodeFile)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if info.Mode().Perm() != 0o600 {
		return "", fmt.Errorf("register: %s must be mode 0600 (found %04o); refusing a group/world-readable setup code", SetupCodeFile, info.Mode().Perm())
	}
	b, err := fsys.ReadFile(SetupCodeFile)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// DeleteSetupCodeFile zeroes the file (when possible) and removes it.
// Used after a successful registration; on failure the file stays for
// retry.
func DeleteSetupCodeFile(fsys FS) error {
	if _, err := fsys.Stat(SetupCodeFile); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	// Overwrite with zeros first when possible.
	if err := fsys.WriteFile(SetupCodeFile, make([]byte, 4096), 0o600); err == nil {
		_ = fsys.WriteFile(SetupCodeFile, nil, 0o600)
	}
	return fsys.Remove(SetupCodeFile)
}

// SetupCodePath is the absolute path of the setup-code file (for tests
// that point it elsewhere).
func SetupCodePath(dir string) string {
	if dir == "" {
		return SetupCodeFile
	}
	return filepath.Join(dir, "setup-code")
}
