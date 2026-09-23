// SPDX-License-Identifier: Apache-2.0

package register

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/version"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// fakeFS is an in-memory FS for ResolveInput tests.
type fakeFS struct {
	files map[string][]byte
	modes map[string]fs.FileMode
}

func newFakeFS() *fakeFS {
	return &fakeFS{files: map[string][]byte{}, modes: map[string]fs.FileMode{}}
}

func (f *fakeFS) ReadFile(path string) ([]byte, error) {
	b, ok := f.files[path]
	if !ok {
		return nil, os.ErrNotExist
	}
	return b, nil
}

func (f *fakeFS) Stat(path string) (fs.FileInfo, error) {
	b, ok := f.files[path]
	if !ok {
		return nil, os.ErrNotExist
	}
	return fakeFileInfo{size: int64(len(b)), mode: f.modes[path]}, nil
}

func (f *fakeFS) Remove(path string) error {
	delete(f.files, path)
	return nil
}

func (f *fakeFS) WriteFile(path string, data []byte, perm os.FileMode) error {
	f.files[path] = append([]byte(nil), data...)
	f.modes[path] = perm
	return nil
}

type fakeFileInfo struct {
	size int64
	mode fs.FileMode
}

func (fakeFileInfo) Name() string        { return "setup-code" }
func (f fakeFileInfo) Size() int64       { return f.size }
func (f fakeFileInfo) Mode() fs.FileMode { return f.mode }
func (fakeFileInfo) ModTime() time.Time  { return time.Time{} }
func (fakeFileInfo) IsDir() bool         { return false }
func (fakeFileInfo) Sys() any            { return nil }

func noEnv(string) string { return "" }

func code(t *testing.T, sc apitypes.SetupCode) string {
	t.Helper()
	s, err := apitypes.EncodeSetupCode(sc)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestResolveInput_SetupCodeFlag(t *testing.T) {
	fsys := newFakeFS()
	in, err := ResolveInput(Flags{SetupCode: code(t, apitypes.SetupCode{URL: "https://cp.example.com", Token: strings.Repeat("a", 43)})}, noEnv, fsys)
	if err != nil {
		t.Fatal(err)
	}
	if in.CPURL != "https://cp.example.com" || in.Token.Reveal() != strings.Repeat("a", 43) {
		t.Fatalf("input = %+v", in)
	}
}

func TestResolveInput_CpURLAndTokenFlags(t *testing.T) {
	in, err := ResolveInput(Flags{CPURL: "https://cp.example.com", Token: "tok123"}, noEnv, newFakeFS())
	if err != nil {
		t.Fatal(err)
	}
	if in.CPURL != "https://cp.example.com" || in.Token.Reveal() != "tok123" {
		t.Fatalf("input = %+v", in)
	}
}

func TestResolveInput_EnvSCASetupCode(t *testing.T) {
	env := func(k string) string {
		if k == "SCA_SETUP_CODE" {
			return code(t, apitypes.SetupCode{URL: "https://cp.example.com", Token: strings.Repeat("b", 43)})
		}
		return ""
	}
	in, err := ResolveInput(Flags{}, env, newFakeFS())
	if err != nil {
		t.Fatal(err)
	}
	if in.CPURL != "https://cp.example.com" {
		t.Fatalf("input = %+v", in)
	}
}

func TestResolveInput_FilePrecedenceLowest(t *testing.T) {
	fsys := newFakeFS()
	fsys.files[SetupCodeFile] = []byte(code(t, apitypes.SetupCode{URL: "https://from-file", Token: strings.Repeat("c", 43)}))
	fsys.modes[SetupCodeFile] = 0o600
	env := func(k string) string {
		if k == "SCA_SETUP_CODE" {
			return code(t, apitypes.SetupCode{URL: "https://from-env", Token: strings.Repeat("d", 43)})
		}
		return ""
	}
	// env beats file
	in, err := ResolveInput(Flags{}, env, fsys)
	if err != nil {
		t.Fatal(err)
	}
	if in.CPURL != "https://from-env" {
		t.Fatalf("env should beat file, got %s", in.CPURL)
	}
	// flags beat env
	in, err = ResolveInput(Flags{CPURL: "https://from-flags", Token: "tok"}, env, fsys)
	if err != nil {
		t.Fatal(err)
	}
	if in.CPURL != "https://from-flags" {
		t.Fatalf("flags should beat env, got %s", in.CPURL)
	}
	// file used when nothing else
	in, err = ResolveInput(Flags{}, noEnv, fsys)
	if err != nil {
		t.Fatal(err)
	}
	if in.CPURL != "https://from-file" {
		t.Fatalf("file should be used last, got %s", in.CPURL)
	}
}

func TestResolveInput_FlagsAndSetupCodeMutuallyExclusive(t *testing.T) {
	_, err := ResolveInput(Flags{CPURL: "https://x", SetupCode: "sca1.abc"}, noEnv, newFakeFS())
	if err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("err = %v, want mutually exclusive", err)
	}
}

func TestResolveInput_SetupCodeFileMustBe0600(t *testing.T) {
	fsys := newFakeFS()
	fsys.files[SetupCodeFile] = []byte(code(t, apitypes.SetupCode{URL: "https://x", Token: strings.Repeat("e", 43)}))
	fsys.modes[SetupCodeFile] = 0o644
	_, err := ResolveInput(Flags{}, noEnv, fsys)
	if err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("err = %v, want 0600 refusal", err)
	}
}

func TestResolveInput_RejectsCodeWithoutSca1Prefix(t *testing.T) {
	_, err := ResolveInput(Flags{SetupCode: "ABCD-EFGH-1234"}, noEnv, newFakeFS())
	if err == nil || !strings.Contains(err.Error(), "sca1") {
		t.Fatalf("err = %v, want sca1 prefix error", err)
	}
}

func TestResolveInput_RejectsBadBase64AndMissingFields(t *testing.T) {
	if _, err := ResolveInput(Flags{SetupCode: "sca1.!!!not-base64!!!"}, noEnv, newFakeFS()); err == nil {
		t.Fatal("bad base64 accepted")
	}
	// Missing u or t.
	bad, _ := apitypes.EncodeSetupCode(apitypes.SetupCode{URL: "https://x"})
	if _, err := ResolveInput(Flags{SetupCode: bad}, noEnv, newFakeFS()); err == nil {
		t.Fatal("missing token accepted")
	}
}

func TestResolveInput_PinFromCodeUsedWhenNoFlag(t *testing.T) {
	pin := "sha256:" + strings.Repeat("ab", 32)
	in, err := ResolveInput(Flags{SetupCode: code(t, apitypes.SetupCode{URL: "https://x", Token: strings.Repeat("f", 43), Pin: pin})}, noEnv, newFakeFS())
	if err != nil {
		t.Fatal(err)
	}
	if in.Pin != pin {
		t.Fatalf("pin = %q, want %q", in.Pin, pin)
	}
	// Flag pin wins.
	in, err = ResolveInput(Flags{SetupCode: code(t, apitypes.SetupCode{URL: "https://x", Token: strings.Repeat("f", 43), Pin: pin}), Pin: "sha256:" + strings.Repeat("cd", 32)}, noEnv, newFakeFS())
	if err != nil {
		t.Fatal(err)
	}
	if in.Pin != "sha256:"+strings.Repeat("cd", 32) {
		t.Fatalf("flag pin should win, got %q", in.Pin)
	}
}

func TestResolveInput_MinVersionAboveAgentRefused(t *testing.T) {
	old := version.Version
	version.Version = "0.1.0"
	defer func() { version.Version = old }()
	_, err := ResolveInput(Flags{SetupCode: code(t, apitypes.SetupCode{URL: "https://x", Token: strings.Repeat("g", 43), MinVersion: "9.9.9"})}, noEnv, newFakeFS())
	if err == nil || !strings.Contains(err.Error(), "agent_too_old") {
		t.Fatalf("err = %v, want agent_too_old", err)
	}
}

func TestDeleteSetupCodeFile(t *testing.T) {
	fsys := newFakeFS()
	fsys.files[SetupCodeFile] = []byte("sca1.xxx")
	fsys.modes[SetupCodeFile] = 0o600
	if err := DeleteSetupCodeFile(fsys); err != nil {
		t.Fatal(err)
	}
	if _, err := fsys.Stat(SetupCodeFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("file still present: %v", err)
	}
	// Missing file is a no-op.
	if err := DeleteSetupCodeFile(fsys); err != nil {
		t.Fatal(err)
	}
}

func TestSetupCodePath(t *testing.T) {
	if SetupCodePath("") != SetupCodeFile {
		t.Fatalf("default path = %q", SetupCodePath(""))
	}
	if got := SetupCodePath("/tmp/x"); got != filepath.Join("/tmp/x", "setup-code") {
		t.Fatalf("path = %q", got)
	}
}
