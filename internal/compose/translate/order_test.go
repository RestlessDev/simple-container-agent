// SPDX-License-Identifier: Apache-2.0

package translate

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/compose"
)

func TestOrder_DependsOn(t *testing.T) {
	p := &compose.Project{Name: "p", Services: []compose.Service{
		{Name: "web", DependsOn: map[string]compose.Condition{"db": compose.ConditionStarted, "cache": compose.ConditionStarted}},
		{Name: "db", DependsOn: map[string]compose.Condition{"cache": compose.ConditionStarted}},
		{Name: "cache"},
	}}
	got, err := orderServices(p)
	if err != nil {
		t.Fatalf("orderServices: %v", err)
	}
	want := []string{"cache", "db", "web"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("order: got %v, want %v", got, want)
	}
}

func TestOrder_StableTiesByServiceName(t *testing.T) {
	p := &compose.Project{Name: "p", Services: []compose.Service{
		{Name: "zed"},
		{Name: "alpha"},
		{Name: "mid"},
	}}
	got, err := orderServices(p)
	if err != nil {
		t.Fatalf("orderServices: %v", err)
	}
	want := []string{"alpha", "mid", "zed"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("order: got %v, want %v", got, want)
	}
}

func TestOrder_CycleIsError(t *testing.T) {
	p := &compose.Project{Name: "p", Services: []compose.Service{
		{Name: "a", DependsOn: map[string]compose.Condition{"b": compose.ConditionStarted}},
		{Name: "b", DependsOn: map[string]compose.Condition{"c": compose.ConditionStarted}},
		{Name: "c", DependsOn: map[string]compose.Condition{"a": compose.ConditionStarted}},
	}}
	_, err := orderServices(p)
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.InvalidCompose {
		t.Fatalf("orderServices: got %v, want InvalidCompose", err)
	}
	if !strings.Contains(ae.Message, "a") || !strings.Contains(ae.Message, "b") || !strings.Contains(ae.Message, "c") {
		t.Fatalf("cycle message %q does not name the cycle services", ae.Message)
	}
}

func TestOrder_UnknownDependencyIsError(t *testing.T) {
	p := &compose.Project{Name: "p", Services: []compose.Service{
		{Name: "web", DependsOn: map[string]compose.Condition{"ghost": compose.ConditionStarted}},
	}}
	_, err := orderServices(p)
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.InvalidCompose {
		t.Fatalf("orderServices: got %v, want InvalidCompose", err)
	}
	if !strings.Contains(ae.Message, "ghost") {
		t.Fatalf("message %q does not name the unknown service", ae.Message)
	}
}
