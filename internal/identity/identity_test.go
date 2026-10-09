// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/sys"
)

// seededRand is a deterministic byte source for tests (the same seed
// always produces the same bytes). testutil.SeededRand cannot be used
// here: testutil imports identity for GenCert.
type seededRand struct{ next uint64 }

func seeded(seed int64) io.Reader {
	// #nosec G115 -- deliberate bit-pattern reuse of the seed.
	return &seededRand{next: uint64(seed)}
}

func (r *seededRand) Read(p []byte) (int, error) {
	for i := range p {
		r.next = r.next*6364136223846793005 + 1442695040888963407
		x := r.next
		x ^= x >> 12
		x ^= x << 25
		x ^= x >> 27
		p[i] = byte(x * 2685821657736338717 >> 56)
	}
	return len(p), nil
}

func testClock() sys.Clock {
	return sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
}

func TestLoadOrCreate_CreatesAllKeysWithModes(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "identity")
	id, created, err := LoadOrCreate(dir, seeded(42), testClock())
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	if !created {
		t.Fatalf("expected created=true on first run")
	}
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("dir perm: got %o, want 700", perm)
	}
	for _, f := range identityFiles {
		info, err := os.Stat(filepath.Join(dir, f))
		if err != nil {
			t.Fatalf("stat %s: %v", f, err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("%s perm: got %o, want 600", f, perm)
		}
	}
	if len(id.SignPriv) != ed25519.PrivateKeySize || len(id.EncPriv) != 32 {
		t.Fatalf("unexpected key sizes: sign=%d enc=%d", len(id.SignPriv), len(id.EncPriv))
	}
}

func TestLoadOrCreate_SecondCallLoadsSameIdentity(t *testing.T) {
	dir := t.TempDir()
	id1, created1, err := LoadOrCreate(dir, seeded(42), testClock())
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	if !created1 {
		t.Fatalf("expected created=true on first run")
	}
	id2, created2, err := LoadOrCreate(dir, seeded(99), testClock())
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	if created2 {
		t.Fatalf("expected created=false on second run")
	}
	if !bytes.Equal(id1.SignPriv.Seed(), id2.SignPriv.Seed()) {
		t.Fatalf("sign key changed")
	}
	if !bytes.Equal(id1.EncPriv, id2.EncPriv) {
		t.Fatalf("enc key changed")
	}
	if id1.WGPriv != id2.WGPriv {
		t.Fatalf("wg key changed")
	}
	if !bytes.Equal(id1.TLS.Certificate[0], id2.TLS.Certificate[0]) {
		t.Fatalf("tls cert changed")
	}
	if id1.CertPin != id2.CertPin {
		t.Fatalf("pin changed: %s vs %s", id1.CertPin, id2.CertPin)
	}
	if !bytes.Equal(id1.SignPub, id2.SignPub) || !bytes.Equal(id1.EncPub, id2.EncPub) || id1.WGPub != id2.WGPub {
		t.Fatalf("public keys changed")
	}
}

func TestLoadOrCreate_ConcurrentFirstBoot(t *testing.T) {
	// The systemd service and `scagent doctor` both boot on a fresh
	// install and race the same empty identity dir. The flock must
	// serialize them so nobody observes a half-created identity.
	dir := filepath.Join(t.TempDir(), "identity")
	const n = 4
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() {
			_, _, err := LoadOrCreate(dir, seeded(int64(i+1)), testClock())
			errs <- err
		}()
	}
	for i := 0; i < n; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent LoadOrCreate: %v", err)
		}
	}
	// Exactly one set of files, and they must not have been replaced by
	// a second creator winning the race.
	_, created, err := LoadOrCreate(dir, seeded(42), testClock())
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	if created {
		t.Fatalf("expected created=false after concurrent first boot")
	}
	entries, err := filepath.Glob(filepath.Join(dir, ".tmp-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("leftover temp files after concurrent create: %v", entries)
	}
}

func TestLoadOrCreate_DoesNotRewriteExistingFiles(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := LoadOrCreate(dir, seeded(42), testClock()); err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	before := map[string]time.Time{}
	for _, f := range identityFiles {
		info, err := os.Stat(filepath.Join(dir, f))
		if err != nil {
			t.Fatalf("stat %s: %v", f, err)
		}
		before[f] = info.ModTime()
	}
	time.Sleep(10 * time.Millisecond)
	if _, _, err := LoadOrCreate(dir, seeded(42), testClock()); err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	for _, f := range identityFiles {
		info, err := os.Stat(filepath.Join(dir, f))
		if err != nil {
			t.Fatalf("stat %s: %v", f, err)
		}
		if !info.ModTime().Equal(before[f]) {
			t.Fatalf("%s was rewritten", f)
		}
	}
}

func TestLoadOrCreate_PartialDirIsError(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := LoadOrCreate(dir, seeded(42), testClock()); err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	// Wipe tls.key and tls.crt: a half-wiped identity must error, not
	// silently mix old and new keys.
	if err := os.Remove(filepath.Join(dir, tlsKeyFile)); err != nil {
		t.Fatalf("remove tls.key: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, tlsCertFile)); err != nil {
		t.Fatalf("remove tls.crt: %v", err)
	}
	if _, _, err := LoadOrCreate(dir, seeded(42), testClock()); err == nil {
		t.Fatalf("expected error for partial identity")
	} else if !bytes.Contains([]byte(err.Error()), []byte("re-bootstrap")) {
		t.Fatalf("error should tell the operator what to do, got: %v", err)
	}
}

func TestLoadOrCreate_DeterministicWithSeededRand(t *testing.T) {
	id1, _, err := LoadOrCreate(t.TempDir(), seeded(42), testClock())
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	id2, _, err := LoadOrCreate(t.TempDir(), seeded(42), testClock())
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	if !bytes.Equal(id1.SignPriv.Seed(), id2.SignPriv.Seed()) {
		t.Fatalf("sign seeds differ")
	}
	if !bytes.Equal(id1.EncPriv, id2.EncPriv) {
		t.Fatalf("enc keys differ")
	}
	if id1.WGPriv != id2.WGPriv {
		t.Fatalf("wg keys differ")
	}
	if !bytes.Equal(id1.TLS.Certificate[0], id2.TLS.Certificate[0]) {
		t.Fatalf("certificate bytes differ")
	}
	if id1.CertPin != id2.CertPin {
		t.Fatalf("pins differ")
	}
}

func TestLoadOrCreate_HealsMissingCert(t *testing.T) {
	dir := t.TempDir()
	id1, _, err := LoadOrCreate(dir, seeded(42), testClock())
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	// Simulate a crash between writing tls.key and tls.crt.
	if err := os.Remove(filepath.Join(dir, tlsCertFile)); err != nil {
		t.Fatalf("remove tls.crt: %v", err)
	}
	id2, created, err := LoadOrCreate(dir, seeded(99), testClock())
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	if created {
		t.Fatalf("healing must not report created=true")
	}
	if !bytes.Equal(id1.SignPriv.Seed(), id2.SignPriv.Seed()) {
		t.Fatalf("healing must not touch sign.key")
	}
	if !bytes.Equal(id1.EncPriv, id2.EncPriv) {
		t.Fatalf("healing must not touch enc.key")
	}
	if id1.WGPriv != id2.WGPriv {
		t.Fatalf("healing must not touch wg.key")
	}
	// The cert is regenerated from the same tls.key, so the pin is stable.
	if id1.CertPin != id2.CertPin {
		t.Fatalf("pin changed after heal: %s vs %s", id1.CertPin, id2.CertPin)
	}
	if _, err := os.Stat(filepath.Join(dir, tlsCertFile)); err != nil {
		t.Fatalf("tls.crt not rewritten: %v", err)
	}
}

func TestLoadOrCreate_CertKeyMismatchIsError(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := LoadOrCreate(dir, seeded(42), testClock()); err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	// Replace tls.crt with a cert from a different key.
	other, _, err := LoadOrCreate(t.TempDir(), seeded(7), testClock())
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, tlsCertFile), marshalCertPEM(other.TLS.Certificate[0]), 0o600); err != nil {
		t.Fatalf("write tls.crt: %v", err)
	}
	if _, _, err := LoadOrCreate(dir, seeded(42), testClock()); err == nil {
		t.Fatalf("expected error for cert/key mismatch")
	}
}

func TestRotate_PersistsAtomicallyAndKeepsOldUntilSwap(t *testing.T) {
	dir := t.TempDir()
	id, _, err := LoadOrCreate(dir, seeded(42), testClock())
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	oldPin := id.CertPin
	oldCert := id.TLS.Certificate[0]

	resp, err := id.Rotate(context.Background(), seeded(99), testClock())
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	// The in-memory cert is still the old one until the swap.
	if !bytes.Equal(id.TLS.Certificate[0], oldCert) {
		t.Fatalf("in-memory cert changed before NextTLSConfig")
	}
	if id.CertPin != oldPin {
		t.Fatalf("in-memory pin changed before NextTLSConfig")
	}
	// The response carries the new pin.
	if resp.TLSSPKI == oldPin {
		t.Fatalf("rotate returned the old pin")
	}
	if !bytes.HasPrefix([]byte(resp.TLSSPKI), []byte("sha256:")) {
		t.Fatalf("bad pin form: %q", resp.TLSSPKI)
	}
	// The new files are on disk.
	cfg := id.NextTLSConfig()
	if len(cfg.Certificates) != 1 {
		t.Fatalf("NextTLSConfig: want 1 certificate")
	}
	if id.CertPin != resp.TLSSPKI {
		t.Fatalf("pin not swapped: %s vs %s", id.CertPin, resp.TLSSPKI)
	}
	if bytes.Equal(id.TLS.Certificate[0], oldCert) {
		t.Fatalf("cert not swapped")
	}
}

func TestRotate_ReturnsNewSPKIPin(t *testing.T) {
	dir := t.TempDir()
	id, _, err := LoadOrCreate(dir, seeded(42), testClock())
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	resp, err := id.Rotate(context.Background(), seeded(99), testClock())
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	// The pin in the response matches the cert on disk after restart.
	id2, _, err := LoadOrCreate(dir, seeded(1), testClock())
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	if id2.CertPin != resp.TLSSPKI {
		t.Fatalf("restart pin %s != response pin %s", id2.CertPin, resp.TLSSPKI)
	}
}

func TestRotate_CrashBetweenWriteAndSwapRecovers(t *testing.T) {
	dir := t.TempDir()
	id, _, err := LoadOrCreate(dir, seeded(42), testClock())
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	oldPin := id.CertPin
	resp, err := id.Rotate(context.Background(), seeded(99), testClock())
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	// Crash: NextTLSConfig is never called. Restart loads whichever pair
	// is complete on disk — here the new one.
	id2, created, err := LoadOrCreate(dir, seeded(1), testClock())
	if err != nil {
		t.Fatalf("LoadOrCreate after crash: %v", err)
	}
	if created {
		t.Fatalf("restart after rotate must not create a new identity")
	}
	if id2.CertPin != resp.TLSSPKI {
		t.Fatalf("restart pin %s != response pin %s", id2.CertPin, resp.TLSSPKI)
	}
	if id2.CertPin == oldPin {
		t.Fatalf("restart still has the old pin")
	}
	// The crashed in-memory identity still serves the old cert.
	if id.CertPin != oldPin {
		t.Fatalf("crashed identity swapped before NextTLSConfig")
	}
}

func TestRotate_PrivateKeysNeverInResponse(t *testing.T) {
	dir := t.TempDir()
	id, _, err := LoadOrCreate(dir, seeded(42), testClock())
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	resp, err := id.Rotate(context.Background(), seeded(99), testClock())
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if resp.PublicKeys.Sign == "" || resp.PublicKeys.Enc == "" {
		t.Fatalf("response must carry the public sign and enc keys")
	}
	if resp.PublicKeys.WG != "" || resp.PublicKeys.TLSSPKI != "" {
		t.Fatalf("rotate response must not carry wg or tls_spki in public_keys")
	}
	if resp.EffectiveAt.IsZero() {
		t.Fatalf("effective_at missing")
	}
}
