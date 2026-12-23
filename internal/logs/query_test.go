// SPDX-License-Identifier: Apache-2.0

package logs

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func TestParseQuery(t *testing.T) {
	both := []string{"stdout", "stderr"}
	for _, tc := range []struct {
		query string
		want  Query
	}{
		{"", Query{Tail: DefaultTail, Timestamps: true, Streams: both}},
		{"service=web&tail=5&follow=true", Query{Service: "web", Tail: 5, Timestamps: true, Streams: both, Follow: true}},
		{"tail=all&timestamps=false&stream=stderr", Query{Tail: -1, Streams: []string{"stderr"}}},
		{"stream=stdout,%20stderr", Query{Tail: DefaultTail, Timestamps: true, Streams: both}},
		{"since=10&until=1970-01-01T00:00:20Z", Query{Tail: DefaultTail, Timestamps: true, Streams: both,
			Since: time.Unix(10, 0).UTC(), Until: time.Unix(20, 0).UTC()}},
	} {
		v, err := url.ParseQuery(tc.query)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ParseQuery(v, time.Time{})
		if err != nil {
			t.Errorf("%q: %v", tc.query, err)
			continue
		}
		if d := cmp.Diff(tc.want, got); d != "" {
			t.Errorf("%q (-want +got):\n%s", tc.query, d)
		}
	}
}

func TestParseQuery_NamesTheBadParameter(t *testing.T) {
	for query, param := range map[string]string{
		"tail=0": "tail", "tail=x": "tail", "since=x": "since", "until=x": "until", "since=2&until=1": "since",
		"timestamps=x": "timestamps", "stream=stdin": "stream", "follow=x": "follow",
	} {
		v, err := url.ParseQuery(query)
		if err != nil {
			t.Fatal(err)
		}
		_, err = ParseQuery(v, time.Time{})
		var ae *apierr.Error
		if !errors.As(err, &ae) || ae.Code != apierr.InvalidRequest || ae.Details["parameter"] != param {
			t.Errorf("%q: err = %v, want invalid_request for %q", query, err, param)
		}
	}
}

// chanSource serves each container from a channel the test controls.
type chanSource map[string]chan podman.LogLine

func (s chanSource) Logs(_ context.Context, id string, _ podman.LogOptions) (<-chan podman.LogLine, error) {
	ch, ok := s[id]
	if !ok {
		return nil, errors.New("no such container")
	}
	return ch, nil
}

func recv(t *testing.T, ch <-chan apitypes.LogLine) (apitypes.LogLine, bool) {
	t.Helper()
	select {
	case l, ok := <-ch:
		return l, ok
	case <-time.After(10 * time.Second):
		t.Fatal("no line and no end after 10 s")
		return apitypes.LogLine{}, false
	}
}

// Follow passes a line on although another service is silent, and ends
// when the services that logged are done.
func TestReader_FollowIsLive(t *testing.T) {
	src := chanSource{"c1": make(chan podman.LogLine), "c2": make(chan podman.LogLine), "c3": make(chan podman.LogLine)}
	out, err := NewReader(src).Read(t.Context(), map[string]string{"web": "c1", "db": "c2", "quiet": "c3"},
		Query{Follow: true, Streams: []string{"stdout"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct{ id, svc, text string }{
		{"c1", "web", "one"}, {"c1", "web", "two"}, {"c2", "db", "three"}, {"c1", "web", "four"},
	} {
		src[step.id] <- podman.LogLine{Stream: "stdout", Text: step.text}
		l, ok := recv(t, out)
		if !ok || l.Service != step.svc || l.Line != step.text {
			t.Fatalf("got %+v (open %v), want %q from %s", l, ok, step.text, step.svc)
		}
	}
	close(src["c1"])
	close(src["c2"])
	if l, ok := recv(t, out); ok {
		t.Fatalf("got %+v after every active service ended", l)
	}
}

func TestReader_CancelEndsTheStream(t *testing.T) {
	for _, follow := range []bool{true, false} {
		src := chanSource{"c1": make(chan podman.LogLine)}
		ctx, cancel := context.WithCancel(t.Context())
		out, err := NewReader(src).Read(ctx, map[string]string{"web": "c1"}, Query{Follow: follow})
		if err != nil {
			t.Fatal(err)
		}
		src["c1"] <- podman.LogLine{Text: "one"}
		if _, ok := recv(t, out); !ok {
			t.Fatal("no first line")
		}
		cancel()
		if l, ok := recv(t, out); ok {
			t.Fatalf("follow=%v: got %+v after cancel", follow, l)
		}
	}
}

// A container whose logs cannot be read does not hold up the others.
func TestReader_SourceErrorSkipsTheService(t *testing.T) {
	src := chanSource{"c1": make(chan podman.LogLine, 1)}
	src["c1"] <- podman.LogLine{Text: "one"}
	close(src["c1"])
	out, err := NewReader(src).Read(t.Context(), map[string]string{"web": "c1", "gone": "c9"}, Query{})
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, out); len(got) != 1 || got[0].Service != "web" {
		t.Fatalf("got %+v, want the one line of web", got)
	}
}
