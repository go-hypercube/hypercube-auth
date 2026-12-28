package auth

import (
	"fmt"
	"testing"
	"time"

	rl "github.com/go-hypercube/go-hypercube/ratelimiter"
	memorylimit "github.com/go-hypercube/hypercube-ratelimiter-memory"
	"github.com/stretchr/testify/require"
)

// TestConfigurableRateLimitPolicies catches ignored algorithms, periods, or bucket normalization.
func TestConfigurableRateLimitPolicies(t *testing.T) {
	f := newFixture(t, nil)
	for _, namespace := range []string{"auth/ip", "auth/identifier", "auth/mfa-enroll"} {
		for _, algorithm := range []rl.Algorithm{rl.FixedWindow, rl.SlidingWindow, rl.SlidingWindowCounter, rl.TokenBucket, rl.GCRA} {
			t.Run(namespace+"/"+string(algorithm), func(t *testing.T) {
				o := f.s.options
				policy := rl.Policy{Algorithm: algorithm, Limit: 3, Period: 90 * time.Second}
				switch namespace {
				case "auth/ip":
					o.IPRateLimit = policy
				case "auth/identifier":
					o.IdentifierRateLimit = policy
				case "auth/mfa-enroll":
					o.MFAEnrollmentRateLimit = policy
				}
				var received rl.Policy
				o.NewRateLimiter = func(name string, policy rl.Policy) (rl.Limiter, error) {
					if name == namespace {
						received = policy
					}
					return memorylimit.NewWithClock(policy, f.clock.Now)
				}
				_, err := NewService(o, f.store)
				require.NoError(t, err)
				if algorithm == rl.TokenBucket || algorithm == rl.GCRA {
					policy.Burst = 3
				}
				require.Equal(t, policy, received)
			})
		}
	}
}

// TestCustomIPRateLimitAdmission catches enforcement still using a one-minute window or ignoring burst capacity.
func TestCustomIPRateLimitAdmission(t *testing.T) {
	for _, tc := range []struct {
		name     string
		policy   rl.Policy
		capacity int
		wait     time.Duration
	}{
		{"long fixed window", rl.Policy{Algorithm: rl.FixedWindow, Limit: 1, Period: 2 * time.Minute}, 1, 2 * time.Minute},
		{"bucket burst", rl.Policy{Algorithm: rl.TokenBucket, Limit: 1, Period: time.Minute, Burst: 2}, 2, time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, func(o *Options) { o.IPRateLimit = tc.policy })
			login := func(i int) error {
				_, err := f.s.Login(f.ctx, Email, fmt.Sprintf("missing%d@example.com", i), "bad", LoginOptions{Guard: BearerGuard, IP: "same-ip"})
				return err
			}
			for i := range tc.capacity {
				require.ErrorIs(t, login(i), ErrInvalidCredentials)
			}
			require.ErrorIs(t, login(10), ErrRateLimited)
			f.clock.Advance(tc.wait - time.Microsecond)
			require.ErrorIs(t, login(11), ErrRateLimited)
			f.clock.Advance(time.Microsecond)
			require.ErrorIs(t, login(12), ErrInvalidCredentials)
		})
	}
}

// TestMFAEnrollmentRateIndependentOfChallengeAttempts catches coupling account-wide budgets to individual proof counters.
func TestMFAEnrollmentRateIndependentOfChallengeAttempts(t *testing.T) {
	f := newFixture(t, func(o *Options) {
		o.MFA, o.ChallengeAttempts = MFAOptional, 1
		o.MFAEnrollmentRateLimit = rl.Policy{Algorithm: rl.SlidingWindow, Limit: 2, Period: 2 * time.Minute}
	})
	initial := f.register(t, "mfa-policy@example.com", SessionGuard)
	_, err := f.s.BeginMFAEnrollment(f.ctx, initial.Principal, "")
	require.NoError(t, err)
	for range 2 {
		_, err = f.s.ConfirmMFAEnrollment(f.ctx, initial.Principal, "", "wrong")
		require.ErrorIs(t, err, ErrInvalidChallenge)
	}
	_, err = f.s.ConfirmMFAEnrollment(f.ctx, initial.Principal, "", "wrong")
	require.ErrorIs(t, err, ErrRateLimited)
	f.clock.Advance(time.Minute)
	_, err = f.s.ConfirmMFAEnrollment(f.ctx, initial.Principal, "", "wrong")
	require.ErrorIs(t, err, ErrRateLimited)
	f.clock.Advance(time.Minute)
	_, err = f.s.ConfirmMFAEnrollment(f.ctx, initial.Principal, "", "wrong")
	require.ErrorIs(t, err, ErrInvalidChallenge)
}

// TestInvalidTypedRateLimitPolicies catches direct Go options bypassing configuration validation.
func TestInvalidTypedRateLimitPolicies(t *testing.T) {
	f := newFixture(t, nil)
	for _, namespace := range []string{"auth/ip", "auth/identifier", "auth/mfa-enroll"} {
		for _, policy := range []rl.Policy{
			{Algorithm: "unknown", Limit: 1, Period: time.Minute},
			{Algorithm: rl.FixedWindow, Limit: 1, Period: 0},
			{Algorithm: rl.SlidingWindow, Limit: 1, Period: time.Minute, Burst: 1},
			{Algorithm: rl.TokenBucket, Limit: 1, Period: time.Minute, Burst: -1},
		} {
			o := f.s.options
			switch namespace {
			case "auth/ip":
				o.IPRateLimit = policy
			case "auth/identifier":
				o.IdentifierRateLimit = policy
			case "auth/mfa-enroll":
				o.MFAEnrollmentRateLimit = policy
			}
			calls := 0
			o.NewRateLimiter = func(string, rl.Policy) (rl.Limiter, error) {
				calls++
				return nil, nil
			}
			_, err := New(o)
			require.ErrorIs(t, err, rl.ErrInvalidPolicy)
			require.ErrorContains(t, err, namespace)
			_, err = NewService(o, f.store)
			require.ErrorIs(t, err, rl.ErrInvalidPolicy)
			require.ErrorContains(t, err, namespace)
			require.Zero(t, calls)
		}
	}
}
