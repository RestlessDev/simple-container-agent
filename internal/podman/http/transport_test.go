// SPDX-License-Identifier: Apache-2.0

package http

import "testing"

func TestNew_NormalizesSocketScheme(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"", "/run/podman/podman.sock"},
		{"/run/podman/podman.sock", "/run/podman/podman.sock"},
		{"unix:///run/podman/podman.sock", "/run/podman/podman.sock"},
		{"unix:///var/run/docker.sock", "/var/run/docker.sock"},
	}
	for _, tc := range cases {
		c := New(Config{Socket: tc.in})
		if c.socket != tc.want {
			t.Errorf("New(Socket=%q).socket = %q, want %q", tc.in, c.socket, tc.want)
		}
	}
}

func TestNormalizeSocket(t *testing.T) {
	cases := map[string]string{
		"unix:///run/podman/podman.sock": "/run/podman/podman.sock",
		"/run/podman/podman.sock":        "/run/podman/podman.sock",
		"":                               "",
	}
	for in, want := range cases {
		if got := normalizeSocket(in); got != want {
			t.Errorf("normalizeSocket(%q) = %q, want %q", in, got, want)
		}
	}
}
