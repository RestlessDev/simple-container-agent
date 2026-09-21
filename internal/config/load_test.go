// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
)

func TestDefault_IsValid(t *testing.T) {
	cfg := Default()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Default().Validate() = %v, want nil", err)
	}
}

func TestLoad_MissingFileReturnsDefaults(t *testing.T) {
	cfg, err := Load(filepath.Join(t.TempDir(), "nope.yaml"), func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(Default(), *cfg); diff != "" {
		t.Fatalf("missing file should give defaults:\n%s", diff)
	}
}

func TestLoad_MinimalOverridesOnlyGivenKeys(t *testing.T) {
	cfg, err := Load(filepath.Join("testdata", "minimal.yaml"), func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	want := Default()
	want.Agent.APIPort = 9000
	want.Ports.Range = [2]int{21000, 29999}
	if diff := cmp.Diff(want, *cfg); diff != "" {
		t.Fatalf("minimal file should only override its keys:\n%s", diff)
	}
}

func TestLoad_FullFileRoundTrip(t *testing.T) {
	cfg, err := Load(filepath.Join("testdata", "full.yaml"), func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	want := Default()
	want.Agent.APIPort = 9443
	want.Limits.ReserveMemory = 1 * GiB
	want.Limits.MaxDeployments = 25
	want.Wireguard.ListenPublic = false
	want.Metrics.SampleInterval = Duration(10 * time.Second)
	if diff := cmp.Diff(want, *cfg, cmpopts.EquateEmpty()); diff != "" {
		t.Fatalf("full.yaml round trip mismatch:\n%s", diff)
	}
}

func TestLoad_UnknownKeyRejected(t *testing.T) {
	_, err := Load(filepath.Join("testdata", "unknown_key.yaml"), func(string) string { return "" })
	if err == nil {
		t.Fatal("unknown key should be an error")
	}
	if !strings.Contains(err.Error(), "data_dirr") {
		t.Fatalf("error should mention the unknown key, got: %v", err)
	}
}

func TestLoad_EmptyFileIsDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "empty.yaml")
	if err := os.WriteFile(path, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(Default(), *cfg); diff != "" {
		t.Fatalf("empty file should give defaults:\n%s", diff)
	}
}

func TestByteSize_Parsing(t *testing.T) {
	cases := []struct {
		in   string
		want ByteSize
	}{
		{"512MiB", 512 << 20},
		{"1GiB", 1 << 30},
		{"1024", 1024},
		{"50 MiB", 50 << 20},
		{"256kib", 256 << 10},
		{"2TiB", 2 << 40},
		{"0", 0},
	}
	for _, c := range cases {
		var b ByteSize
		if err := b.parse(c.in); err != nil {
			t.Errorf("parse(%q) = %v, want %d", c.in, err, c.want)
			continue
		}
		if b != c.want {
			t.Errorf("parse(%q) = %d, want %d", c.in, b, c.want)
		}
	}
}

func TestByteSize_RejectsNegative(t *testing.T) {
	var b ByteSize
	if err := b.parse("-512MiB"); err == nil {
		t.Fatal("negative byte size should be rejected")
	}
}

func TestByteSize_RejectsDecimalUnits(t *testing.T) {
	for _, in := range []string{"512MB", "1GB", "50KB"} {
		var b ByteSize
		err := b.parse(in)
		if err == nil {
			t.Errorf("parse(%q) should be rejected", in)
			continue
		}
		if !strings.Contains(err.Error(), "MiB") {
			t.Errorf("parse(%q) error should hint at binary units, got: %v", in, err)
		}
	}
}

func TestByteSize_RejectsFractions(t *testing.T) {
	var b ByteSize
	if err := b.parse("1.5GiB"); err == nil {
		t.Fatal("fractional byte size should be rejected")
	}
}

func TestByteSize_RejectsOverflow(t *testing.T) {
	var b ByteSize
	if err := b.parse("99999999999999999999TiB"); err == nil {
		t.Fatal("overflowing byte size should be rejected")
	}
}

func TestDuration_Parsing(t *testing.T) {
	cases := []struct {
		in   string
		want time.Duration
	}{
		{"5s", 5 * time.Second},
		{"168h", 168 * time.Hour},
		{"10s", 10 * time.Second},
		{"500ms", 500 * time.Millisecond},
	}
	for _, c := range cases {
		var d Duration
		if err := d.parse(c.in); err != nil {
			t.Errorf("parse(%q) = %v, want %v", c.in, err, c.want)
			continue
		}
		if time.Duration(d) != c.want {
			t.Errorf("parse(%q) = %v, want %v", c.in, time.Duration(d), c.want)
		}
	}
}

func TestDuration_RejectsGarbage(t *testing.T) {
	var d Duration
	if err := d.parse("soon"); err == nil {
		t.Fatal("garbage duration should be rejected")
	}
}

func TestYAMLRoundTrip_Default(t *testing.T) {
	// Marshaling Default() back to YAML and re-loading it must be a no-op;
	// this catches snake_case tag typos.
	dir := t.TempDir()
	path := filepath.Join(dir, "roundtrip.yaml")
	cfg := Default()
	body, err := cfg.MarshalYAML()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(cfg, *got, cmpopts.EquateEmpty()); diff != "" {
		t.Fatalf("YAML round trip mismatch:\n%s", diff)
	}
}
