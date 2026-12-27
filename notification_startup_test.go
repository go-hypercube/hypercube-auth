package auth

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-hypercube/go-hypercube/app"
	"github.com/go-hypercube/go-hypercube/config"
	"github.com/go-hypercube/go-hypercube/database"
	"github.com/go-hypercube/go-hypercube/job/payload"
	memorycache "github.com/go-hypercube/hypercube-cache-memory"
	mail "github.com/go-hypercube/hypercube-mail"
	notification "github.com/go-hypercube/hypercube-notification"
	memoryqueue "github.com/go-hypercube/hypercube-queue-memory"
	"github.com/stretchr/testify/require"
)

// TestAuthStartupNotificationReadiness enforces required channel, queue, job, and encryption dependencies.
func TestAuthStartupNotificationReadiness(t *testing.T) {
	for _, scenario := range []string{"ready reversed order", "missing plugin", "missing channel", "missing sender", "queue disabled", "missing encryption", "no identifiers"} {
		t.Run(scenario, func(t *testing.T) {
			f := newFixture(t, nil)
			options := f.s.options
			options.Notifications = nil
			options.Store = f.store
			options.Phone = false
			options.Email = scenario != "no identifiers"
			authentication, err := New(options)
			require.NoError(t, err)
			mailChannel, err := notification.NewMailChannel(notification.MailChannelOptions{From: mail.Address{Address: "auth@example.com"}, Transport: mail.TransportFunc(func(context.Context, mail.Message) error { t.Fatal("startup called provider"); return nil })})
			require.NoError(t, err)
			if scenario == "missing sender" {
				mailChannel, err = notification.NewMailChannel(notification.MailChannelOptions{Transport: mail.TransportFunc(func(context.Context, mail.Message) error { return nil })})
				require.NoError(t, err)
			}
			nOptions := notification.Options{Channels: []notification.Channel{mailChannel}, Queue: notification.QueueOptions{Enabled: scenario != "queue disabled"}}
			if scenario == "missing channel" {
				nOptions.Channels = nil
			}
			notifications, err := notification.New(notification.PluginOptions{Service: nOptions})
			require.NoError(t, err)
			protector, err := payload.New(payload.Options{ActiveKeyID: "test", Keys: map[string][]byte{"test": bytes.Repeat([]byte{7}, 32)}})
			require.NoError(t, err)
			if scenario == "missing encryption" || scenario == "no identifiers" {
				protector, err = payload.New(payload.Options{})
				require.NoError(t, err)
			}
			cfg, err := config.NewEnvConfigFromString("")
			require.NoError(t, err)
			host, err := app.New(&app.Options{Config: cfg, Database: f.db, DatabaseDialect: database.SQLite, Cache: memorycache.New(), Queue: memoryqueue.New(), Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), JobPayloadEncryption: protector})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, host.Shutdown(context.Background())) })
			require.NoError(t, host.UsePlugin(authentication))
			if scenario != "missing plugin" && scenario != "no identifiers" {
				require.NoError(t, host.UsePlugin(notifications))
			}
			err = host.Setup(t.Context())
			if scenario == "ready reversed order" || scenario == "no identifiers" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}

// TestNotificationUIFollowsIdentifierSettings preserves recovery independently of registration.
func TestNotificationUIFollowsIdentifierSettings(t *testing.T) {
	for _, scenario := range []struct {
		name                       string
		email, phone, registration bool
	}{{"email", true, false, true}, {"phone", false, true, true}, {"registration disabled", true, false, false}, {"no identifiers", false, false, true}} {
		t.Run(scenario.name, func(t *testing.T) {
			f := newFixture(t, func(o *Options) {
				o.Email = scenario.email
				o.Phone = scenario.phone
				o.Registration = scenario.registration
			})
			handler, _ := authHandler(t, f, nil)
			enabled := scenario.email || scenario.phone
			for _, page := range []struct {
				path    string
				enabled bool
			}{{"/auth/register", enabled && scenario.registration}, {"/auth/password/reset", enabled}} {
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://example.com"+page.path, nil))
				if page.enabled {
					require.Equal(t, http.StatusOK, response.Code)
				} else {
					require.Equal(t, http.StatusNotFound, response.Code)
				}
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://example.com/auth/login", nil))
			require.Equal(t, http.StatusOK, response.Code)
			if enabled {
				require.Contains(t, response.Body.String(), "/auth/password/reset")
			} else {
				require.NotContains(t, response.Body.String(), "/auth/password/reset")
			}
			if enabled && scenario.registration {
				require.Contains(t, response.Body.String(), "/auth/register")
			} else {
				require.NotContains(t, response.Body.String(), "/auth/register")
			}
		})
	}
}

// TestStandaloneRequiresReadyNotifications requires delivery even with registration disabled.
func TestStandaloneRequiresReadyNotifications(t *testing.T) {
	f := newFixture(t, nil)
	for _, registration := range []bool{true, false} {
		options := f.s.options
		options.Registration = registration
		options.Notifications = nil
		_, err := New(options)
		require.NoError(t, err, "plugin resolution may happen later")
		_, err = NewService(options, f.store)
		require.ErrorIs(t, err, ErrUnavailable)
		options.Email, options.Phone = false, false
		_, err = NewService(options, f.store)
		require.NoError(t, err)
	}
}
