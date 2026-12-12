package auth

import (
	"fmt"
	"testing"
	"time"

	"github.com/go-hypercube/go-hypercube/config"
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

// TestRateLimitPolicyConfig catches missing per-rule configuration and lost default policies.
func TestRateLimitPolicyConfig(t *testing.T) {
	cfg, err := config.NewEnvConfigFromString("AUTH_EMAIL=false\nAUTH_PHONE=false\n" +
		"AUTH_IP_RATE_ALGORITHM=token_bucket\nAUTH_IP_RATE_LIMIT=12\nAUTH_IP_RATE_PERIOD=2m\nAUTH_IP_RATE_BURST=4\n" +
		"AUTH_IDENTIFIER_RATE_ALGORITHM=sliding_window\nAUTH_IDENTIFIER_RATE_LIMIT=3\nAUTH_IDENTIFIER_RATE_PERIOD=90s\n" +
		"AUTH_MFA_ENROLL_RATE_ALGORITHM=gcra\nAUTH_MFA_ENROLL_RATE_LIMIT=7\nAUTH_MFA_ENROLL_RATE_PERIOD=5m\nAUTH_CHALLENGE_ATTEMPTS=2\n")
	require.NoError(t, err)
	o, err := OptionsFromConfig(cfg)
	require.NoError(t, err)
	require.Equal(t, rl.Policy{Algorithm: rl.TokenBucket, Limit: 12, Period: 2 * time.Minute, Burst: 4}, o.IPRateLimit)
	require.Equal(t, rl.Policy{Algorithm: rl.SlidingWindow, Limit: 3, Period: 90 * time.Second}, o.IdentifierRateLimit)
	require.Equal(t, rl.Policy{Algorithm: rl.GCRA, Limit: 7, Period: 5 * time.Minute, Burst: 7}, o.MFAEnrollmentRateLimit)
	require.Equal(t, 2, o.ChallengeAttempts)
	cfg, err = config.NewEnvConfigFromString("AUTH_EMAIL=false\nAUTH_PHONE=false\n")
	require.NoError(t, err)
	o, err = OptionsFromConfig(cfg)
	require.NoError(t, err)
	require.Equal(t, rl.Policy{Algorithm: rl.FixedWindow, Limit: 30, Period: time.Minute}, o.IPRateLimit)
	require.Equal(t, rl.Policy{Algorithm: rl.FixedWindow, Limit: 5, Period: time.Minute}, o.IdentifierRateLimit)
	require.Equal(t, rl.Policy{Algorithm: rl.FixedWindow, Limit: 5, Period: time.Minute}, o.MFAEnrollmentRateLimit)
}

// TestInvalidRateLimitPolicyConfig catches invalid user policies before constructing any backend.
func TestInvalidRateLimitPolicyConfig(t *testing.T) {
	for _, prefix := range []string{"AUTH_IP_RATE", "AUTH_IDENTIFIER_RATE", "AUTH_MFA_ENROLL_RATE"} {
		for _, setting := range []string{"ALGORITHM=unknown", "LIMIT=0", "LIMIT=1000000001", "LIMIT=abc", "PERIOD=0s", "PERIOD=1ns", "PERIOD=25h", "PERIOD=abc", "BURST=1", "BURST=-1", "BURST=abc"} {
			t.Run(prefix+"_"+setting, func(t *testing.T) {
				cfg, err := config.NewEnvConfigFromString("AUTH_EMAIL=false\nAUTH_PHONE=false\n" + prefix + "_" + setting + "\n")
				require.NoError(t, err)
				_, err = OptionsFromConfig(cfg)
				require.ErrorContains(t, err, prefix)
			})
		}
	}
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
