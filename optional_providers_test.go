package auth

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/go-hypercube/go-hypercube/app"
	"github.com/go-hypercube/go-hypercube/config"
	"github.com/go-hypercube/go-hypercube/job"
	"github.com/go-hypercube/go-hypercube/queue"
	"github.com/go-hypercube/go-hypercube/session"
	memorycache "github.com/go-hypercube/hypercube-cache-memory"
	mail "github.com/go-hypercube/hypercube-mail"
	notification "github.com/go-hypercube/hypercube-notification"
	"github.com/stretchr/testify/require"
)

// TestAPIProviderRequirements checks resolved auth overrides without shared cache or queue.
func TestAPIProviderRequirements(t *testing.T) {
	for _, mode := range []string{"missing", "invalid", "override", "disabled"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t, nil)
			o := f.s.options
			o.Store = f.store
			o.Web = false
			o.API = mode != "disabled"
			o.Sessions = nil
			if mode == "invalid" {
				o.Sessions = &session.Provider{}
			}
			if mode == "override" {
				var err error
				o.Sessions, err = session.New(session.Options{Store: session.CacheStore{Cache: memorycache.New()}})
				require.NoError(t, err)
			}
			p, err := New(o)
			require.NoError(t, err)
			cfg, err := config.NewEnvConfigFromString("")
			require.NoError(t, err)
			a, err := app.New(&app.Options{Config: cfg, Logger: slog.Default()})
			require.NoError(t, err)
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				require.NoError(t, a.Shutdown(ctx))
			})
			require.NoError(t, a.UsePlugin(p))
			err = a.Setup(t.Context())
			switch mode {
			case "missing":
				require.ErrorIs(t, err, ErrUnavailable)
				require.ErrorIs(t, err, session.ErrProviderRequired)
			case "invalid":
				require.ErrorIs(t, err, ErrUnavailable)
				require.ErrorIs(t, err, session.ErrInvalidOptions)
			default:
				require.NoError(t, err)
				require.NoError(t, a.Boot(t.Context()))
			}
			require.Nil(t, a.Cache())
			require.Nil(t, a.Sessions())
		})
	}
}

// TestNotificationDependencyPreservesSharedQueueErrors checks real dispatch readiness through both wrappers.
func TestNotificationDependencyPreservesSharedQueueErrors(t *testing.T) {
	f := newFixture(t, nil)
	cfg, err := config.NewEnvConfigFromString("")
	require.NoError(t, err)
	host, err := app.New(&app.Options{Config: cfg, Logger: slog.Default()})
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		require.NoError(t, host.Shutdown(ctx))
	})
	channel, err := notification.NewMailChannel(notification.MailChannelOptions{From: mail.Address{Address: "auth@example.com"}, Transport: mail.TransportFunc(func(context.Context, mail.Message) error { t.Fatal("readiness submitted mail"); return nil })})
	require.NoError(t, err)
	service, err := notification.NewService(notification.Options{Channels: []notification.Channel{channel}, Queue: notification.QueueOptions{Enabled: true}, Dispatcher: host})
	require.NoError(t, err)
	options := f.s.options
	options.Phone = false
	options.Email = true
	options.Notifications = service
	_, err = NewService(options, f.store)
	for _, cause := range []error{ErrUnavailable, notification.ErrQueueUnavailable, queue.ErrQueueRequired, job.ErrDispatchUnavailable} {
		require.ErrorIs(t, err, cause)
	}
}
