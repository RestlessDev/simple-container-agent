// SPDX-License-Identifier: Apache-2.0

package cpkit

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

var sha256PinPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// validateKeys checks the agent's public keys (guide §5.3): sign must be
// present and base64url; enc must be 32 bytes base64url; tls_spki must be
// "sha256:<64 hex>".
func validateKeys(pk apitypes.PublicKeys) error {
	if len(pk.Sign) == 0 {
		return errors.New("missing sign key")
	}
	if _, err := base64.RawURLEncoding.DecodeString(pk.Sign); err != nil {
		return errors.New("sign key is not base64url")
	}
	if len(pk.Enc) > 0 {
		b, err := base64.RawURLEncoding.DecodeString(pk.Enc)
		if err != nil || len(b) != 32 {
			return errors.New("enc key must be 32 bytes base64url")
		}
	}
	if pk.TLSSPKI != "" && !sha256PinPattern.MatchString(pk.TLSSPKI) {
		return errors.New("tls_spki must be sha256:<64 hex>")
	}
	return nil
}

func mustDecodeEd25519(s string) ed25519.PublicKey {
	b, _ := base64.RawURLEncoding.DecodeString(s)
	return ed25519.PublicKey(b)
}

func mustDecodeBytes(s string) []byte {
	b, _ := base64.RawURLEncoding.DecodeString(s)
	return b
}

// newAgentID returns an agent_id of the form agt_ + 10 random chars
// (guide §5.3).
func newAgentID(rnd io.Reader) string {
	var b [10]byte
	if _, err := io.ReadFull(rnd, b[:]); err != nil {
		_, _ = rand.Read(b[:])
	}
	return "agt_" + base64.RawURLEncoding.EncodeToString(b[:])
}

// versionLess reports whether a < b as dotted numeric versions.
func versionLess(a, b string) bool {
	as := strings.Split(a, ".")
	bs := strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		var ai, bi int
		fmt.Sscanf(as[i], "%d", &ai)
		fmt.Sscanf(bs[i], "%d", &bi)
		if ai != bi {
			return ai < bi
		}
	}
	return len(as) < len(bs)
}
