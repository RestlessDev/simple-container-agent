// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"sync"
	"testing"
)

func TestKeySet_ReplaceIsAtomicForReaders(t *testing.T) {
	priv := guidePrivateKey(t)
	pub := priv.Public().(ed25519.PublicKey)
	ks := NewKeySet(PinnedKey{ID: "k1", Pub: pub, Role: RoleAdmin})

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					ks.Lookup("k1")
					ks.ContainsPub(pub)
				}
			}
		}()
	}
	for i := 0; i < 100; i++ {
		ks.Replace([]PinnedKey{{ID: "k1", Pub: pub, Role: RoleAdmin}, {ID: "k2", Pub: pub, Role: RoleReadOnly}})
	}
	close(stop)
	wg.Wait()

	if _, ok := ks.Lookup("k2"); !ok {
		t.Error("k2 missing after Replace")
	}
	if _, ok := ks.Lookup("k1"); !ok {
		t.Error("k1 missing after Replace")
	}
	if _, ok := ks.Lookup("nope"); ok {
		t.Error("unknown key found")
	}
	// Both k1 and k2 share the same public key in this test, so ContainsPub
	// may return either; it must find one.
	if _, ok := ks.ContainsPub(pub); !ok {
		t.Error("ContainsPub did not find the public key")
	}
}

func TestRole_Allows(t *testing.T) {
	cases := []struct {
		role   Role
		method string
		want   bool
	}{
		{RoleAdmin, "GET", true},
		{RoleAdmin, "HEAD", true},
		{RoleAdmin, "POST", true},
		{RoleAdmin, "PUT", true},
		{RoleAdmin, "PATCH", true},
		{RoleAdmin, "DELETE", true},
		{RoleReadOnly, "GET", true},
		{RoleReadOnly, "HEAD", true},
		{RoleReadOnly, "POST", false},
		{RoleReadOnly, "PUT", false},
		{RoleReadOnly, "PATCH", false},
		{RoleReadOnly, "DELETE", false},
		{Role(0), "GET", false},
	}
	for _, tc := range cases {
		if got := tc.role.Allows(tc.method); got != tc.want {
			t.Errorf("%v.Allows(%s) = %v, want %v", tc.role, tc.method, got, tc.want)
		}
	}
}

func TestParseRole(t *testing.T) {
	if r, err := ParseRole("read-only"); err != nil || r != RoleReadOnly {
		t.Errorf("ParseRole(read-only) = %v, %v", r, err)
	}
	if r, err := ParseRole("admin"); err != nil || r != RoleAdmin {
		t.Errorf("ParseRole(admin) = %v, %v", r, err)
	}
	if r, err := ParseRole("ADMIN"); err != nil || r != RoleAdmin {
		t.Errorf("ParseRole(ADMIN) = %v, %v", r, err)
	}
	if _, err := ParseRole("root"); err == nil {
		t.Error("ParseRole(root) succeeded, want error")
	}
	if _, err := ParseRole(""); err == nil {
		t.Error("ParseRole(\"\") succeeded, want error")
	}
}

func TestNewNonce_LengthAndCharset(t *testing.T) {
	for i := 0; i < 100; i++ {
		n, err := NewNonce(rand.Reader)
		if err != nil {
			t.Fatalf("NewNonce: %v", err)
		}
		if len(n) != 22 {
			t.Errorf("nonce length = %d, want 22", len(n))
		}
		for _, c := range n {
			if !strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", c) {
				t.Errorf("nonce %q contains invalid char %q", n, c)
			}
		}
	}
}
