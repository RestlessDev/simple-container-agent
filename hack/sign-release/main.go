// SPDX-License-Identifier: Apache-2.0

// Command sign-release manages the agent's release key and signs release
// tarballs (guide §18.2, docs/releasing.md).
//
// Usage:
//
//	sign-release keygen                  # generate a fresh Ed25519 keypair
//	sign-release sign <version> <tarball>  # sign a tarball; writes <tarball>.sig
//	sign-release publish <version> <tarball>  # sign + stage the release inputs
//
// The private key is read from the environment variable SCA_RELEASE_KEY
// (a base64 raw-PKCS8 Ed25519 key) or from the file named by
// SCA_RELEASE_KEY_FILE. It is never written to the repository; the public
// half is written to internal/selfupdate/release-key.pub by keygen.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"

	"github.com/RestlessDev/simple-container-agent/internal/selfupdate"
)

const usage = `sign-release: manage the agent release key and sign release tarballs

usage:
  sign-release keygen                     generate a keypair; write the public
                                          half to internal/selfupdate/release-key.pub
  sign-release sign <version> <tarball>   sign a release tarball; writes <tarball>.sig
  sign-release publish <version> <url> <tarball>
                                          sign and print the upgrade request fields

The private key comes from $SCA_RELEASE_KEY (base64 raw PKCS8) or the file
named by $SCA_RELEASE_KEY_FILE. keygen prints these so you can store the
secret out of band.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "keygen":
		os.Exit(runKeygen())
	case "sign":
		if len(os.Args) < 4 {
			fmt.Fprint(os.Stderr, usage)
			os.Exit(2)
		}
		os.Exit(runSign(os.Args[2], os.Args[3]))
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

func runKeygen() int {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fmt.Fprintln(os.Stderr, "keygen:", err)
		return 1
	}
	f, err := os.OpenFile("internal/selfupdate/release-key.pub", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		fmt.Fprintln(os.Stderr, "keygen:", err)
		return 1
	}
	if _, err := fmt.Fprintf(f, "%s\n", base64.StdEncoding.EncodeToString(pub)); err != nil {
		fmt.Fprintln(os.Stderr, "keygen:", err)
		return 1
	}
	_ = f.Close()

	// Encode the private key as base64 raw PKCS8 for safe storage.
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "keygen:", err)
		return 1
	}
	keyB64 := base64.StdEncoding.EncodeToString(der)
	fmt.Println("wrote public key to internal/selfupdate/release-key.pub")
	fmt.Println()
	fmt.Println("Store this private key somewhere safe (an env var or a secret")
	fmt.Println("manager; for example a GitHub Actions secret). It must NEVER be")
	fmt.Println("committed:")
	fmt.Println()
	fmt.Println("  SCA_RELEASE_KEY=" + keyB64)
	return 0
}

func runSign(version, tarball string) int {
	priv, err := loadPrivateKey()
	if err != nil {
		fmt.Fprintln(os.Stderr, "sign:", err)
		return 1
	}
	sum, err := sha256File(tarball)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sign:", err)
		return 1
	}
	msg := selfupdate.SigningInputBytes(version, sum)
	sig := ed25519.Sign(priv, msg)
	sigB64 := base64.StdEncoding.EncodeToString(sig)

	out := tarball + ".sig"
	if err := os.WriteFile(out, []byte(sigB64+"\n"), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "sign:", err)
		return 1
	}
	fmt.Printf("sha256=%s\n", sum)
	fmt.Printf("signature=%s\n", sigB64)
	fmt.Printf("wrote %s\n", out)
	return 0
}

func sha256File(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:]), nil
}

func loadPrivateKey() (ed25519.PrivateKey, error) {
	var raw []byte
	if v := os.Getenv("SCA_RELEASE_KEY_FILE"); v != "" {
		b, err := os.ReadFile(v)
		if err != nil {
			return nil, err
		}
		if b64, err := base64.StdEncoding.DecodeString(string(b)); err == nil {
			b = b64
		}
		raw = b
	} else if v := os.Getenv("SCA_RELEASE_KEY"); v != "" {
		raw, _ = base64.StdEncoding.DecodeString(v)
	} else {
		return nil, fmt.Errorf("set SCA_RELEASE_KEY or SCA_RELEASE_KEY_FILE")
	}
	key, err := x509.ParsePKCS8PrivateKey(raw)
	if err != nil {
		// maybe a PEM blob
		block, _ := pem.Decode(raw)
		if block == nil {
			return nil, err
		}
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key is not an Ed25519 private key")
	}
	return priv, nil
}

var _ = filepath.Join
