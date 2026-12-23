// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"reflect"
	"testing"
)

func TestImagesOfOthers(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	for i, d := range []struct{ id, state, image string }{
		{"app-a", "running", "a:1"},
		{"app-b", "running", "shared:1"},
		{"app-c", "stopped", "shared:1"},
		{"app-d", "deleting", "d:1"},
		{"app-e", "failed", "e:1"},
	} {
		if err := s.CreateDeployment(ctx, Deployment{ID: d.id, State: d.state, Desired: "running", SpecJSON: []byte("{}"), SpecHash: "h", IDMapIndex: i}); err != nil {
			t.Fatal(err)
		}
		if err := s.UpsertService(ctx, Service{DeploymentID: d.id, Name: "web", ImageRef: d.image}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.ImagesOfOthers(ctx, "app-a")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"e:1", "shared:1"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if _, err := s.db.ExecContext(ctx, "DROP TABLE services"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ImagesOfOthers(ctx, "app-a"); err == nil {
		t.Fatal("no error without the table")
	}
}
