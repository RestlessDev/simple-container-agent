// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"encoding/json"
	"testing"
)

// TestList_EnvelopeAlwaysHasItemsAndNext pins the {items,next} envelope:
// items is always present (never null) and next marshals as null when
// absent (guide §9.5).
func TestList_EnvelopeAlwaysHasItemsAndNext(t *testing.T) {
	l := List[HostnameRow]{Items: []HostnameRow{
		{Hostname: "blog.customer.com", DeploymentID: "app-1", Service: "web", ContainerPort: 8080, Protocol: "tcp", HostIP: "10.77.0.7", HostPort: 20417},
	}}
	b, err := json.Marshal(l)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if _, ok := m["items"]; !ok {
		t.Errorf("missing items key in %s", b)
	}
	if v, ok := m["next"]; !ok || v != nil {
		t.Errorf("next = %v, want explicit null", m["next"])
	}
	// Empty list still has items: [].
	empty := List[HostnameRow]{}
	b, err = json.Marshal(empty)
	if err != nil {
		t.Fatalf("marshal empty: %v", err)
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal empty: %v", err)
	}
	if v, ok := m["items"]; !ok || v == nil {
		t.Errorf("empty list items = %v, want []", m["items"])
	}
	// Round trip with a next cursor.
	next := "op_9f2c41d07a3b5e8c1d2f3a4b"
	l.Next = &next
	b, err = json.Marshal(l)
	if err != nil {
		t.Fatalf("marshal with next: %v", err)
	}
	var back List[HostnameRow]
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if back.Next == nil || *back.Next != next {
		t.Errorf("next did not round-trip: %v", back.Next)
	}
	if len(back.Items) != 1 || back.Items[0].Hostname != "blog.customer.com" {
		t.Errorf("items did not round-trip: %+v", back.Items)
	}
}
