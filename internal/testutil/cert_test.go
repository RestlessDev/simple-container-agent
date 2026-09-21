// SPDX-License-Identifier: Apache-2.0

package testutil

import (
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/RestlessDev/simple-container-agent/code/internal/identity"
)

// TestGenCert_UsableForTLS: the generated certificate works in an
// httptest TLS server, and a client that pins the SPKI (skipping
// hostname verification, as the SDK does per guide §5.6) can connect.
func TestGenCert_UsableForTLS(t *testing.T) {
	cert, pin := GenCert(t)
	if !strings.HasPrefix(pin, "sha256:") {
		t.Fatalf("pin form: %q", pin)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{*cert}}
	srv.StartTLS()
	defer srv.Close()

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		// #nosec G402 -- the test pins the SPKI manually below instead of
		// verifying the chain.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no peer certificate")
			}
			if identity.SPKIPin(cs.PeerCertificates[0]) != pin {
				return errors.New("SPKI pin mismatch")
			}
			return nil
		},
	}}}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if string(body) != "ok" {
		t.Fatalf("body: got %q, want %q", body, "ok")
	}
}
