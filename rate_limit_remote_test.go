package auth

import (
	"context"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	rl "github.com/go-hypercube/go-hypercube/ratelimiter"
	redislimit "github.com/go-hypercube/hypercube-ratelimiter-redis"
	valkeylimit "github.com/go-hypercube/hypercube-ratelimiter-valkey"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/valkey-io/valkey-go"
)

// TestRemoteRateLimiters verifies auth with independent real-server clients.
func TestRemoteRateLimiters(t *testing.T) {
	for _, backend := range []string{"redis", "valkey"} {
		t.Run(backend, func(t *testing.T) {
			variable := strings.ToUpper(backend) + "_ADDR"
			addr := os.Getenv(variable)
			if addr == "" {
				t.Skip("set " + variable + " for real-server integration")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			prefix := "auth-test:" + uuid.NewString() + "/"
			options := DefaultOptions()
			options.Phone = true
			options.MFA = MFAOptional
			options.Hasher = fastHasher{}
			options.Keys = map[string][]byte{"test": []byte(strings.Repeat("k", 32))}
			options.ActiveKey = "test"
			options.Sender = SenderFunc(func(context.Context, Message) error { return nil })
			f := newFixture(t, nil)
			services := make([]*Service, 0, 2)
			for range 2 {
				options.NewRateLimiter = remoteRateLimiterFactory(t, ctx, backend, addr, prefix)
				service, err := NewService(options, f.store)
				require.NoError(t, err)
				services = append(services, service)
			}
			exerciseAuthRateLimits(t, ctx, services[0], services[1])
		})
	}
}

// remoteRateLimiterFactory owns one client and cleans only its test namespace.
func remoteRateLimiterFactory(t *testing.T, ctx context.Context, backend, addr, prefix string) func(string, rl.Policy) (rl.Limiter, error) {
	t.Helper()
	var factory func(string, rl.Policy) (rl.Limiter, error)
	var scan func(context.Context, uint64, string) ([]string, uint64, error)
	var remove func(context.Context, string) error
	if backend == "redis" {
		client := redis.NewClient(&redis.Options{Addr: addr, MaxRetries: -1, DialTimeout: 5 * time.Second})
		t.Cleanup(func() { require.NoError(t, client.Close()) })
		require.NoError(t, client.Ping(ctx).Err())
		factory = func(namespace string, policy rl.Policy) (rl.Limiter, error) {
			return redislimit.New(client, policy, prefix+namespace)
		}
		scan = func(ctx context.Context, cursor uint64, pattern string) ([]string, uint64, error) {
			return client.Scan(ctx, cursor, pattern, 100).Result()
		}
		remove = func(ctx context.Context, key string) error { return client.Del(ctx, key).Err() }
	} else {
		client, err := valkey.NewClient(valkey.ClientOption{InitAddress: []string{addr}, Dialer: net.Dialer{Timeout: 5 * time.Second}})
		require.NoError(t, err)
		t.Cleanup(client.Close)
		require.NoError(t, client.Do(ctx, client.B().Ping().Build()).Error())
		factory = func(namespace string, policy rl.Policy) (rl.Limiter, error) {
			return valkeylimit.New(client, policy, prefix+namespace)
		}
		scan = func(ctx context.Context, cursor uint64, pattern string) ([]string, uint64, error) {
			page, err := client.Do(ctx, client.B().Scan().Cursor(cursor).Match(pattern).Count(100).Build()).AsScanEntry()
			return page.Elements, page.Cursor, err
		}
		remove = func(ctx context.Context, key string) error {
			return client.Do(ctx, client.B().Del().Key(key).Build()).Error()
		}
	}
	scopes := make(map[string]bool)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for scope := range scopes {
			var cursor uint64
			for {
				keys, next, err := scan(cleanup, cursor, "hypercube:ratelimiter:{"+scope+":*}")
				if !assert.NoError(t, err, "scan rate limiter namespace") {
					return
				}
				for _, key := range keys {
					assert.NoError(t, remove(cleanup, key), "delete rate limiter key")
				}
				cursor = next
				if cursor == 0 {
					break
				}
			}
		}
	})
	return func(namespace string, policy rl.Policy) (rl.Limiter, error) {
		scopes[policy.Scope(prefix+namespace)] = true
		return factory(namespace, policy)
	}
}
