package auth

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/go-hypercube/go-hypercube/app"
	"github.com/go-hypercube/go-hypercube/event"
	"github.com/go-hypercube/go-hypercube/inspect"
)

// TestInspectorAuthSafeEvents verifies only approved metadata reaches the typed adapter.
func TestInspectorAuthSafeEvents(t *testing.T) {
	i, err := inspect.New(inspect.Options{Redactor: func(_ context.Context, _, v string) (string, error) { return v, nil }})
	if err != nil {
		t.Fatal(err)
	}
	a, err := app.New(&app.Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if err := RegisterInspector(i); err != nil {
		t.Fatal(err)
	}
	if err := i.Attach(a); err != nil {
		t.Fatal(err)
	}
	ctx := event.StartActivity(t.Context())
	if err := a.Events().Publish(ctx, Event{Name: "login_failed", UserID: "alice", Method: "password"}); err != nil {
		t.Fatal(err)
	}
	if err := a.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := i.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	p, err := i.Store().List(t.Context(), inspect.Query{Category: "auth", Failures: true, Related: event.ActivityFrom(ctx).RootID})
	if err != nil || len(p.Entries) != 1 || p.Entries[0].Incomplete || p.Entries[0].Data["user"] != "alice" {
		t.Fatalf("%+v %v", p, err)
	}
}
