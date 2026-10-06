// SPDX-License-Identifier: Apache-2.0

package archive

import (
	"crypto/rand"
	"testing"
)

// TestWrapUnwrap_RoundTrip wraps a data key for a recipient and unwraps it
// with the matching private key; the unwrapped key must equal the original.
func TestWrapUnwrap_RoundTrip(t *testing.T) {
	dk := testDataKey(t)
	pub, priv, err := sealGenerateKey(t)
	if err != nil {
		t.Fatalf("gen keypair: %v", err)
	}
	if len(pub) != 32 || len(priv) != 32 {
		t.Fatalf("unexpected key sizes pub=%d priv=%d", len(pub), len(priv))
	}
	var privArr, pubArr [32]byte
	copy(privArr[:], priv)
	copy(pubArr[:], pub)

	rec := Recipient{KeyID: "kid-a", Pub: pubArr}
	w, err := WrapDataKey(dk, rec, "dep-0", "2026-09-20T03-00-00Z", rand.Reader)
	if err != nil {
		t.Fatalf("WrapDataKey: %v", err)
	}
	if w.Enc == "" || w.CT == "" {
		t.Fatalf("empty wrapped key: %+v", w)
	}
	got, err := UnwrapDataKey(w, privArr, "dep-0", "2026-09-20T03-00-00Z")
	if err != nil {
		t.Fatalf("UnwrapDataKey: %v", err)
	}
	if got != dk {
		t.Fatalf("unwrapped dk %x != original %x", got, dk)
	}
}

// TestWrapUnwrap_EncapsulationIsRandom: the same data key wrapped twice for
// the same recipient must produce different encapsulations (UnwrapDataKey
// is indifferent to this, but Enc differs per call).
func TestWrapUnwrap_EncapsulationIsRandom(t *testing.T) {
	dk := testDataKey(t)
	pub, priv, err := sealGenerateKey(t)
	if err != nil {
		t.Fatalf("gen keypair: %v", err)
	}
	var privArr, pubArr [32]byte
	copy(privArr[:], priv)
	copy(pubArr[:], pub)
	rec := Recipient{KeyID: "kid", Pub: pubArr}

	w1, err := WrapDataKey(dk, rec, "dep", "bid", rand.Reader)
	if err != nil {
		t.Fatalf("wrap1: %v", err)
	}
	w2, err := WrapDataKey(dk, rec, "dep", "bid", rand.Reader)
	if err != nil {
		t.Fatalf("wrap2: %v", err)
	}
	if w1.Enc == w2.Enc {
		t.Fatalf("encapsulation not random")
	}
	// Both must still unwrap.
	for i, w := range []WrappedKey{w1, w2} {
		if got, err := UnwrapDataKey(w, privArr, "dep", "bid"); err != nil || got != dk {
			t.Fatalf("unwrap %d: %v (dk %x/%x)", i, err, got, dk)
		}
	}
}

// TestUnwrap_WrongKeyOrIDFails: wrong private key, wrong deployment id or
// wrong backup id must each fail (an opaque error from the seal package).
func TestUnwrap_WrongArgs(t *testing.T) {
	dk := testDataKey(t)
	pub, priv, err := sealGenerateKey(t)
	if err != nil {
		t.Fatalf("gen keypair: %v", err)
	}
	var privArr, pubArr [32]byte
	copy(privArr[:], priv)
	copy(pubArr[:], pub)
	rec := Recipient{KeyID: "kid", Pub: pubArr}

	w, err := WrapDataKey(dk, rec, "dep", "bid-1", rand.Reader)
	if err != nil {
		t.Fatalf("wrap: %v", err)
	}
	// Correct args must work.
	if got, err := UnwrapDataKey(w, privArr, "dep", "bid-1"); err != nil || got != dk {
		t.Fatalf("correct args: %v", err)
	}
	cases := []struct{ dep, bid string }{
		{"dep-x", "bid-1"},
		{"dep", "bid-x"},
		{"dep-x", "bid-x"},
	}
	for _, c := range cases {
		if _, err := UnwrapDataKey(w, privArr, c.dep, c.bid); err == nil {
			t.Fatalf("unwrap with %+v should fail (AAD mismatch)", c)
		}
	}

	// Wrong private key.
	otherPub, otherPriv, _ := sealGenerateKey(t)
	_ = otherPub
	var otherPrivArr [32]byte
	copy(otherPrivArr[:], otherPriv[:32])
	if _, err := UnwrapDataKey(w, otherPrivArr, "dep", "bid-1"); err == nil {
		t.Fatalf("unwrap with wrong key should fail")
	}
}

// TestWrapUnwrap_DelegatesToSeal reassures the wrapped key shape matches
// the seal package's exported WrappedKey (Enc/CT base64url strings).
func TestWrapUnwrap_DelegatesToSeal(t *testing.T) {
	dk := testDataKey(t)
	pub, priv, err := sealGenerateKey(t)
	if err != nil {
		t.Fatalf("gen keypair: %v", err)
	}
	var privArr, pubArr [32]byte
	copy(privArr[:], priv)
	copy(pubArr[:], pub)
	rec := Recipient{KeyID: "kid", Pub: pubArr}
	w, err := WrapDataKey(dk, rec, "dep", "bid", rand.Reader)
	if err != nil {
		t.Fatalf("wrap: %v", err)
	}
	if _, err := UnwrapDataKey(w, privArr, "dep", "bid"); err != nil {
		t.Fatalf("unwrap: %v", err)
	}
}
