package auth

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-hypercube/go-hypercube/plugin"
	"github.com/stretchr/testify/require"
)

// blockingCleanupStore exposes cancellation of active cleanup without a database or delivery dependency.
type blockingCleanupStore struct {
	// Store is unused by this cleanup-only lifecycle test.
	Store
	// entered supplies the bounded cleanup context.
	entered chan context.Context
	// finished closes after active cleanup observes cancellation.
	finished chan struct{}
}

// Cleanup blocks until the owner cancels its bounded operation context.
func (s *blockingCleanupStore) Cleanup(ctx context.Context, _ time.Time) error {
	s.entered <- ctx
	<-ctx.Done()
	close(s.finished)
	return ctx.Err()
}

// TestCleanupLifecycleCancelsAndJoins checks hourly ownership and idempotent lifecycle calls under virtual time.
func TestCleanupLifecycleCancelsAndJoins(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &blockingCleanupStore{entered: make(chan context.Context, 1), finished: make(chan struct{})}
		p := &Plugin{service: &Service{store: store, options: Options{Clock: time.Now}}}
		scope := plugin.NewAppForPlugin(&plugin.Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
		require.NoError(t, p.Boot(t.Context(), scope))
		require.NoError(t, p.Boot(t.Context(), scope))
		synctest.Wait()
		time.Sleep(time.Hour) // Advance the virtual ticker clock; channel receipt synchronizes cleanup.
		active := <-store.entered
		_, bounded := active.Deadline()
		require.True(t, bounded)
		require.NoError(t, p.Shutdown(t.Context(), scope))
		select {
		case <-store.finished:
		default:
			t.Fatal("cleanup was not joined")
		}
		require.ErrorIs(t, active.Err(), context.Canceled)
		require.NoError(t, p.Shutdown(t.Context(), scope))
		require.NoError(t, p.Boot(t.Context(), scope))
	})
}
