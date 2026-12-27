package auth

import (
	"bytes"
	"context"
	"database/sql"
	"io"
	"log/slog"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-hypercube/go-hypercube/app"
	"github.com/go-hypercube/go-hypercube/config"
	"github.com/go-hypercube/go-hypercube/database"
	"github.com/go-hypercube/go-hypercube/event"
	"github.com/go-hypercube/go-hypercube/i18n"
	"github.com/go-hypercube/go-hypercube/job"
	"github.com/go-hypercube/go-hypercube/job/payload"
	"github.com/go-hypercube/go-hypercube/queue"
	memorycache "github.com/go-hypercube/hypercube-cache-memory"
	mail "github.com/go-hypercube/hypercube-mail"
	notification "github.com/go-hypercube/hypercube-notification"
	sqlqueue "github.com/go-hypercube/hypercube-queue-sql"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/language"
)

// notificationHost creates an encrypted persistent host with caller-owned shutdown.
func notificationHost(t *testing.T, path string, wrappers ...func(queue.Queue) queue.Queue) (*app.App, *sql.DB) {
	t.Helper()
	db, err := sql.Open("sqlite3", path)
	require.NoError(t, err)
	q, err := sqlqueue.New(db, sqlqueue.SQLite, sqlqueue.WithPollingTimeout(0))
	require.NoError(t, err)
	require.NoError(t, q.Migrate(t.Context()))
	protector, err := payload.New(payload.Options{ActiveKeyID: "queue-test", Keys: map[string][]byte{"queue-test": bytes.Repeat([]byte{7}, 32)}})
	require.NoError(t, err)
	var transport queue.Queue = q
	if len(wrappers) > 0 {
		transport = wrappers[0](q)
	}
	cfg, err := config.NewEnvConfigFromString("")
	require.NoError(t, err)
	host, err := app.New(&app.Options{Config: cfg, Database: db, DatabaseDialect: database.SQLite, Cache: memorycache.New(), Queue: transport, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), JobPayloadEncryption: protector})
	require.NoError(t, err)
	return host, db
}

// TestAuthEncryptedRecoveryWithoutBuilders recovers real/no-op jobs with a replacement worker lacking auth catalogs.
func TestAuthEncryptedRecoveryWithoutBuilders(t *testing.T) {
	for _, dummy := range []bool{false, true} {
		t.Run(map[bool]string{false: "real", true: "noop"}[dummy], func(t *testing.T) {
			f := newFixture(t, nil)
			if dummy {
				f.register(t, "private-marker@example.com", SessionGuard)
				f.clock.Advance(time.Minute)
			}
			path := filepath.Join(t.TempDir(), "notifications.db")
			producer, db := notificationHost(t, path)
			c, err := notification.NewMailChannel(notification.MailChannelOptions{From: mail.Address{Address: "auth@example.com"}, Transport: mail.TransportFunc(func(context.Context, mail.Message) error { t.Fatal("producer called provider"); return nil })})
			require.NoError(t, err)
			service, err := notification.NewService(notification.Options{Clock: f.clock.Now, Channels: []notification.Channel{c}, Dispatcher: producer, Queue: notification.QueueOptions{Enabled: true}})
			require.NoError(t, err)
			require.NoError(t, producer.RegisterJob(service.Jobs()...))
			require.NoError(t, service.ValidateQueue(notification.ChannelMail))
			f.s.options.Notifications = service
			ctx := i18n.WithLocale(f.ctx, language.Arabic)
			token, err := f.s.BeginRegistration(ctx, Email, "private-marker@example.com", "ip")
			require.NoError(t, err)
			var stored []byte
			var encoding int
			require.NoError(t, db.QueryRow("SELECT payload,payload_encoding FROM hypercube_queue_messages").Scan(&stored, &encoding))
			require.Equal(t, 1, encoding)
			require.NotContains(t, string(stored), "private-marker")
			require.NotContains(t, string(stored), "رمز التسجيل")
			require.NoError(t, producer.Shutdown(t.Context()))
			require.NoError(t, db.Close())
			worker, workerDB := notificationHost(t, path)
			t.Cleanup(func() {
				require.NoError(t, worker.Shutdown(context.Background()))
				require.NoError(t, workerDB.Close())
			})
			var calls atomic.Int32
			c, err = notification.NewMailChannel(notification.MailChannelOptions{From: mail.Address{Address: "different@example.com"}, Transport: mail.TransportFunc(func(_ context.Context, m mail.Message) error {
				calls.Add(1)
				require.Equal(t, "رمز المصادقة الخاص بك", m.Subject)
				require.Contains(t, m.Text, "رمز التسجيل الخاص بك:")
				require.Empty(t, m.HTML)
				require.Equal(t, "private-marker@example.com", m.To[0].Address)
				return nil
			})})
			require.NoError(t, err)
			replacement, err := notification.NewService(notification.Options{Clock: f.clock.Now, Channels: []notification.Channel{c}, Queue: notification.QueueOptions{Enabled: true}})
			require.NoError(t, err)
			require.NoError(t, worker.RegisterJob(replacement.Jobs()...))
			run, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			settled := make(chan struct{}, 1)
			_, err = event.Subscribe[app.JobEvent](worker.Events(), event.ListenerOptions{Name: "auth-notification-settled"}, func(_ context.Context, e app.JobEvent) error {
				if e.Kind == app.JobEventAcked {
					settled <- struct{}{}
					cancel()
				}
				return nil
			})
			require.NoError(t, err)
			require.NoError(t, worker.Worker(run, app.WorkerOptions{QueueName: "notifications"}))
			select {
			case <-settled:
			default:
				t.Fatal("worker did not acknowledge")
			}
			if dummy {
				require.Zero(t, calls.Load())
			} else {
				require.EqualValues(t, 1, calls.Load())
			}
			require.NotEmpty(t, token)
		})
	}
}

// persistedFailureQueue commits to the real SQL queue then reports a conflicting availability error.
type persistedFailureQueue struct {
	// Queue supplies the real encrypted persistent transport.
	queue.Queue
	// calls counts attempted writes.
	calls int
}

// Push commits once before reporting an unacknowledged enqueue outcome.
func (q *persistedFailureQueue) Push(ctx context.Context, messages ...*queue.Message) error {
	q.calls++
	if err := q.Queue.Push(ctx, messages...); err != nil {
		return err
	}
	return job.ErrDispatchUnavailable
}

// TestPersistedEnqueueErrorRetainsChallenge ensures failed acknowledgment never deletes or resubmits committed state.
func TestPersistedEnqueueErrorRetainsChallenge(t *testing.T) {
	f := newFixture(t, nil)
	var fault *persistedFailureQueue
	host, db := notificationHost(t, filepath.Join(t.TempDir(), "persisted.sqlite"), func(q queue.Queue) queue.Queue { fault = &persistedFailureQueue{Queue: q}; return fault })
	t.Cleanup(func() { require.NoError(t, host.Shutdown(context.Background())); require.NoError(t, db.Close()) })
	c, err := notification.NewMailChannel(notification.MailChannelOptions{From: mail.Address{Address: "auth@example.com"}, Transport: mail.TransportFunc(func(context.Context, mail.Message) error { t.Fatal("unexpected provider"); return nil })})
	require.NoError(t, err)
	service, err := notification.NewService(notification.Options{Clock: f.clock.Now, Channels: []notification.Channel{c}, Dispatcher: host, Queue: notification.QueueOptions{Enabled: true}})
	require.NoError(t, err)
	require.NoError(t, host.RegisterJob(service.Jobs()...))
	f.s.options.Notifications = service
	token, err := f.s.BeginRegistration(f.ctx, Email, "persisted@example.com", "ip")
	require.Empty(t, token)
	require.ErrorIs(t, err, ErrUnavailable)
	require.Equal(t, 1, fault.calls)
	var count int
	require.NoError(t, db.QueryRow("SELECT COUNT(*) FROM hypercube_queue_messages").Scan(&count))
	require.Equal(t, 1, count)
	require.NoError(t, f.db.QueryRow("SELECT COUNT(*) FROM auth_challenges").Scan(&count))
	require.Equal(t, 1, count)
}
