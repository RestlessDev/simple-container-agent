// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"net"
	"os"
)

// sdNotify sends a systemd readiness notification (sd_notify(3)) to
// $NOTIFY_SOCKET. A missing socket is not an error (non-systemd run).
func sdNotify(state string) error {
	sock := os.Getenv("NOTIFY_SOCKET")
	if sock == "" {
		return nil
	}
	addr := &net.UnixAddr{Name: sock, Net: "unixgram"}
	conn, err := net.DialUnix("unixgram", nil, addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte(state))
	if err != nil && errors.Is(err, os.ErrNotExist) {
		return nil // the socket vanished; the service is gone
	}
	return err
}
