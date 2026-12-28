package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/go-hypercube/go-hypercube/app"
	"github.com/go-hypercube/go-hypercube/config"
	"github.com/go-hypercube/go-hypercube/database"
	"github.com/go-hypercube/go-hypercube/ratelimiter"
	"github.com/go-hypercube/go-hypercube/web"
	auth "github.com/go-hypercube/hypercube-auth"
	memorycache "github.com/go-hypercube/hypercube-cache-memory"
	sqlqueue "github.com/go-hypercube/hypercube-queue-sql"
	sqllimit "github.com/go-hypercube/hypercube-ratelimiter-sql"
	_ "github.com/mattn/go-sqlite3"
)

// main reports errors from the standalone authentication example.
func main() {
	if e := run(); e != nil {
		slog.Error("authentication example stopped", "error", e)
		os.Exit(1)
	}
}

// run owns the example database, application lifecycle, and HTTP server.
func run() (runErr error) {
	migrate := flag.Bool("migrate", false, "apply registered migrations and exit")
	env := flag.String("env", ".env", "dotenv file; use an empty string for environment only")
	flag.Parse()
	cfg, e := config.NewEnvConfig(*env)
	if e != nil {
		return e
	}
	options, e := authOptions(cfg)
	if e != nil {
		return e
	}
	options.UI = true
	options.LoginRedirect = "/auth/account"
	db, e := sql.Open("sqlite3", "auth-example.db?_foreign_keys=on&_journal_mode=WAL&_busy_timeout=5000&_txlock=immediate")
	if e != nil {
		return e
	}
	releaseResources := true
	defer func() {
		if releaseResources && !errors.Is(runErr, web.ErrHandlersRunning) {
			runErr = errors.Join(runErr, db.Close())
		}
	}()
	var limits []*sqllimit.Limiter
	options.NewRateLimiter = func(namespace string, policy ratelimiter.Policy) (ratelimiter.Limiter, error) {
		limiter, err := sqllimit.New(db, database.SQLite, policy, namespace)
		if err != nil {
			return nil, err
		}
		limits = append(limits, limiter)
		return limiter, nil
	}
	notifications, protector, notificationQueues, e := notificationConfig(cfg, options)
	if e != nil {
		return e
	}
	queue, e := sqlqueue.New(db, database.SQLite)
	if e != nil {
		return e
	}
	authPlugin, e := auth.New(options)
	if e != nil {
		return e
	}
	application, e := app.New(&app.Options{Database: db, DatabaseDialect: database.SQLite, Cache: memorycache.New(), Queue: queue, Logger: slog.Default(), JobPayloadEncryption: protector})
	if e != nil {
		return e
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if !releaseResources || errors.Is(runErr, web.ErrHandlersRunning) {
			return
		}
		shutdownErr := application.Shutdown(ctx)
		if shutdownErr != nil {
			releaseResources = false
		}
		runErr = errors.Join(runErr, shutdownErr)
	}()
	if notifications != nil {
		if e = application.UsePlugin(notifications); e != nil {
			return e
		}
	}
	if e = application.UsePlugin(authPlugin); e != nil {
		return e
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Setup constructs limiters before migrations or the cleanup worker use them.
	if e = application.Setup(ctx); e != nil {
		return e
	}
	if *migrate {
		if e = migrateQueue(ctx, queue.Migrate); e != nil {
			return e
		}
		migrationCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if e = application.MigrateAllUp(migrationCtx); e != nil {
			return e
		}
		// Every SQL limiter uses the same schema, so one migration installs it.
		return limits[0].Migrate(migrationCtx)
	}
	stopNotifications := startNotificationWorkers(ctx, stop, application, notificationQueues)
	defer func() {
		join, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err := stopNotifications(join)
		if errors.Is(err, errNotificationWorkersRunning) {
			releaseResources = false
		}
		runErr = errors.Join(runErr, err)
	}()
	cleanupCtx, cancelCleanup := context.WithCancel(ctx)
	cleanupDone := make(chan struct{})
	go func() {
		defer close(cleanupDone)
		cleanupRateLimiters(cleanupCtx, limits)
	}()
	defer func() {
		cancelCleanup()
		join, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		select {
		case <-cleanupDone:
		case <-join.Done():
			releaseResources = false
			runErr = errors.Join(runErr, join.Err())
		}
	}()
	httpSettings, httpErr := httpOptions(cfg)
	if httpErr != nil {
		return httpErr
	}
	site := web.New(application, web.WithOptions(httpSettings))
	site.API("/api", func(r *web.Router) {
		r.Get("/private", func(c *web.Context) error {
			p, _ := auth.Current(c.Request.Context())
			return c.JSON(200, map[string]string{"user_id": p.UserID})
		}).Middleware(auth.RequireAuth(auth.BearerGuard))
	})
	return site.Run(ctx)
}

// cleanupRateLimiters prunes caller-owned SQL budgets until the serving lifecycle ends.
func cleanupRateLimiters(ctx context.Context, limits []*sqllimit.Limiter) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cleanup, cancel := context.WithTimeout(ctx, 30*time.Second)
			for _, limiter := range limits {
				if _, err := limiter.DeleteExpired(cleanup); err != nil && ctx.Err() == nil {
					slog.ErrorContext(ctx, "rate limiter cleanup failed", "error", err)
				}
			}
			cancel()
		}
	}
}
