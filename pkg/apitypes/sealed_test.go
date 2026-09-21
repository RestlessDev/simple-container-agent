// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"encoding/json"
	"testing"
)

func TestSealedValue_JSONShape(t *testing.T) {
	s := SealedValue{V: 1, Enc: "4PLnwwGv3ty2J0Mm4N0jow5thH9LzDvfA0nM5ucekB4", CT: "VSf3NWqHzsXQYXZzMrr23VKo2YrUaXBL4n5utAOrkudVJ_c1aofOxdBhdnMyuvbdUqjZitRpcEvifm60A6uS5w"}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	want := `{"v":1,"enc":"4PLnwwGv3ty2J0Mm4N0jow5thH9LzDvfA0nM5ucekB4","ct":"VSf3NWqHzsXQYXZzMrr23VKo2YrUaXBL4n5utAOrkudVJ_c1aofOxdBhdnMyuvbdUqjZitRpcEvifm60A6uS5w"}`
	if string(b) != want {
		t.Errorf("marshal = %s, want %s", b, want)
	}
}

func TestSealedValue_AcceptsCompactStringForm(t *testing.T) {
	obj := `{"v":1,"enc":"4PLnwwGv3ty2J0Mm4N0jow5thH9LzDvfA0nM5ucekB4","ct":"VSf3NWqHzsXQYXZzMrr23VKo2YrUaXBL4n5utAOrkudVJ_c1aofOxdBhdnMyuvbdUqjZitRpcEvifm60A6uS5w"}`
	asString, err := json.Marshal(obj)
	if err != nil {
		t.Fatalf("marshal string: %v", err)
	}
	var s SealedValue
	if err := json.Unmarshal(asString, &s); err != nil {
		t.Fatalf("unmarshal string form: %v", err)
	}
	if s.V != 1 || s.Enc == "" || s.CT == "" {
		t.Errorf("string form decoded to %+v", s)
	}
	var direct SealedValue
	if err := json.Unmarshal([]byte(obj), &direct); err != nil {
		t.Fatalf("unmarshal object form: %v", err)
	}
	if s != direct {
		t.Errorf("string form %+v != object form %+v", s, direct)
	}
}

func TestSealedValue_RejectsGarbage(t *testing.T) {
	cases := []string{
		`42`,
		`[1,2]`,
		`"not json"`,
		`null`,
	}
	for _, in := range cases {
		var s SealedValue
		if err := json.Unmarshal([]byte(in), &s); err == nil {
			t.Errorf("Unmarshal(%s) succeeded (%+v), want error", in, s)
		}
	}
}

func TestEnvSecret_ShapeIsSealedObject(t *testing.T) {
	e := EnvSecret{Sealed: SealedValue{V: 1, Enc: "enc", CT: "ct"}}
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var m map[string]map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	sealed, ok := m["sealed"]
	if !ok {
		t.Fatalf("missing sealed key in %s", b)
	}
	if sealed["v"] != float64(1) || sealed["enc"] != "enc" || sealed["ct"] != "ct" {
		t.Errorf("sealed = %v", sealed)
	}
}
