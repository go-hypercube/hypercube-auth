package auth

import (
	"context"
	"strings"

	"github.com/go-hypercube/go-hypercube/inspect"
)

// RegisterInspector installs the adapter for existing credential-free auth events.
// Application activity values already travel with the event publication context.
func RegisterInspector(i *inspect.Inspector) error {
	return inspect.Register(i, func(_ context.Context, e Event) inspect.Observation {
		status := "completed"
		if strings.Contains(e.Name, "failed") {
			status = "failed"
		}
		return inspect.Observation{Category: "auth", Title: e.Name, Status: status, Time: e.Time, Instant: true, Data: map[string]string{"user": e.UserID, "session": e.SessionID, "method": e.Method}}
	})
}
