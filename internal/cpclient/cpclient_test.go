// SPDX-License-Identifier: Apache-2.0

package cpclient

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/testutil"
)

// cp starts a TLS server with a self-signed certificate that redirects
// /redirect to /.
func cp(t *testing.T, maxVersion uint16) (url, pin string) {
	t.Helper()
	cert, pin := testutil.GenCert(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/", http.StatusFound)
		}
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12, MaxVersion: maxVersion}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL, pin
}

func get(t *testing.T, c *http.Client, url string) (int, error) {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

func TestClients(t *testing.T) {
	url, pin := cp(t, 0)
	_, otherPin := testutil.GenCert(t)
	for name, tc := range map[string]struct {
		client  *http.Client
		wantErr string
	}{
		"matching pin":       {NewHTTPClient(pin), ""},
		"pin in upper case":  {NewHTTPClient(strings.ToUpper(pin)), ""},
		"another pin":        {NewHTTPClient(otherPin), "does not match"},
		"system roots":       {NewHTTPClient(""), "certificate"},
		"insecure dev-only":  {NewInsecureClient(), ""},
		"malformed pin text": {NewHTTPClient("sha256:"), "does not match"},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.client.Timeout != Timeout {
				t.Errorf("timeout = %v, want %v", tc.client.Timeout, Timeout)
			}
			_, err := get(t, tc.client, url)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				// A redirect is returned, not followed.
				if code, err := get(t, tc.client, url+"/redirect"); err != nil || code != http.StatusFound {
					t.Fatalf("redirect: %d, %v; want 302", code, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestClients_RequireTLS13(t *testing.T) {
	url, pin := cp(t, tls.VersionTLS12)
	for name, c := range map[string]*http.Client{"pinned": NewHTTPClient(pin), "insecure": NewInsecureClient()} {
		if _, err := get(t, c, url); err == nil {
			t.Errorf("%s client accepted TLS 1.2", name)
		}
	}
}

func TestPin_NoOrBrokenCertificate(t *testing.T) {
	verify := tlsConfig("sha256:00").VerifyPeerCertificate
	for name, raw := range map[string][][]byte{"none": nil, "broken": {[]byte("x")}} {
		if err := verify(raw, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
