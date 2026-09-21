// SPDX-License-Identifier: Apache-2.0

package secret

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestString_Redacts(t *testing.T) {
	s := String("hunter2")
	cases := []struct {
		name string
		got  string
	}{
		{"fmt.Sprint", fmt.Sprint(s)},
		{"%v", fmt.Sprintf("%v", s)},
		{"%+v", fmt.Sprintf("%+v", s)},
		{"%#v", fmt.Sprintf("%#v", s)},
		//nolint:staticcheck // the %s verb is exactly what this case tests
		{"%s", fmt.Sprintf("%s", s)},
	}
	for _, c := range cases {
		if c.got != "[REDACTED]" {
			t.Errorf("%s = %q, want [REDACTED]", c.name, c.got)
		}
	}

	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(b), `"[REDACTED]"`; got != want {
		t.Errorf("json.Marshal = %s, want %s", got, want)
	}

	var sb strings.Builder
	h := slog.NewTextHandler(&sb, nil)
	rec := slog.NewRecord(time.Time{}, slog.LevelInfo, "msg", 0)
	rec.AddAttrs(slog.Any("password", s))
	if err := h.Handle(context.TODO(), rec); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sb.String(), "hunter2") {
		t.Errorf("slog output leaked the secret: %s", sb.String())
	}
	if !strings.Contains(sb.String(), "[REDACTED]") {
		t.Errorf("slog output should contain [REDACTED]: %s", sb.String())
	}
}

func TestString_JSONUnmarshalKeepsValue(t *testing.T) {
	var got struct {
		Password String `json:"password"`
	}
	if err := json.Unmarshal([]byte(`{"password":"s3cret"}`), &got); err != nil {
		t.Fatal(err)
	}
	if got.Password.Reveal() != "s3cret" {
		t.Fatalf("Reveal() = %q, want %q", got.Password.Reveal(), "s3cret")
	}
}

func TestString_Empty(t *testing.T) {
	if got := fmt.Sprint(String("")); got != "" {
		t.Fatalf("empty secret prints %q, want empty string", got)
	}
	b, err := json.Marshal(String(""))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(b), `""`; got != want {
		t.Fatalf("json.Marshal(empty) = %s, want %s", got, want)
	}
}
