// SPDX-License-Identifier: Apache-2.0

package helpers

import (
	"errors"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// NewSetupCode builds a setup code (guide §5.1): "sca1." + base64url of
// the JSON {u,t,p,l,v}. token must be at least 32 bytes (256 bits); it
// is single-use, enforced by the CP, not here.
func NewSetupCode(cpURL string, token []byte, pin string, labels map[string]string, minVersion string) (string, error) {
	if len(token) < 32 {
		return "", errors.New("helpers: setup-code token must be at least 32 bytes")
	}
	c := apitypes.SetupCode{
		URL:        cpURL,
		Token:      string(token),
		Pin:        pin,
		Labels:     labels,
		MinVersion: minVersion,
	}
	return apitypes.EncodeSetupCode(c)
}
