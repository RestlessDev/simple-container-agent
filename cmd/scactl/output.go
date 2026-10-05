// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
)

// jsonMarshalIndent marshals v as indented JSON.
func jsonMarshalIndent(v any) ([]byte, error) {
	return json.MarshalIndent(v, "", "  ")
}

// jsonDecode decodes JSON from r into v.
func jsonDecode(r io.Reader, v any) error {
	return json.NewDecoder(r).Decode(v)
}

// outputMode is the -o flag value: "json" or "table".
type outputMode int

const (
	outputJSON outputMode = iota
	outputTable
)

// parseOutputMode parses the -o flag.
func parseOutputMode(s string) (outputMode, error) {
	switch strings.ToLower(s) {
	case "", "json":
		return outputJSON, nil
	case "table":
		return outputTable, nil
	}
	return 0, fmt.Errorf("unknown output mode %q (want json or table)", s)
}

// tableWriter returns a tabwriter for aligned table output.
func tableWriter(w io.Writer) *tabwriter.Writer {
	return tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
}

// printTable writes rows (first row is the header) as an aligned table.
func printTable(w io.Writer, rows [][]string) error {
	tw := tableWriter(w)
	for _, row := range rows {
		if _, err := fmt.Fprintln(tw, strings.Join(row, "\t")); err != nil {
			return err
		}
	}
	return tw.Flush()
}
