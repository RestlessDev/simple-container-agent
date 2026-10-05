// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"time"
)

// agentsCmd implements `fakecp agents --url https://127.0.0.1:8443`:
// list registered agents via the admin API.
func agentsCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("agents", flag.ContinueOnError)
	fs.SetOutput(stderr)
	url := fs.String("url", "https://127.0.0.1:8443", "admin API base URL")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // self-signed dev cert
		},
	}
	resp, err := client.Get(*url + "/admin/agents")
	if err != nil {
		fmt.Fprintf(stderr, "agents: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(stderr, "agents: HTTP %d\n", resp.StatusCode)
		return 1
	}
	var out struct {
		Items []adminAgentView `json:"items"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		fmt.Fprintf(stderr, "agents: %v\n", err)
		return 1
	}
	rows := [][]string{{"AGENT_ID", "MACHINE_ID", "TUNNEL_IP", "VERSION", "LAST_SEEN"}}
	for _, a := range out.Items {
		last := ""
		if a.LastSeen != nil {
			last = a.LastSeen.Format(time.RFC3339)
		}
		rows = append(rows, []string{a.AgentID, a.MachineID, a.TunnelIP, a.Version, last})
	}
	if err := printTable(stdout, rows); err != nil {
		fmt.Fprintf(stderr, "agents: %v\n", err)
		return 1
	}
	return 0
}
