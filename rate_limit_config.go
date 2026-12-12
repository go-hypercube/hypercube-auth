package auth

import (
	"fmt"
	"strconv"
	"time"

	"github.com/go-hypercube/go-hypercube/config"
	"github.com/go-hypercube/go-hypercube/ratelimiter"
)

// readRateLimitConfig applies explicitly configured policy fields over the
// defaults and validates every rule before any backend can be constructed.
func (o *Options) readRateLimitConfig(c config.Config) error {
	for _, rule := range []struct {
		// prefix identifies the policy's AUTH_* configuration group.
		prefix string
		// policy receives the normalized algorithm, allowance, period, and burst.
		policy *ratelimiter.Policy
	}{
		{"AUTH_IP_RATE", &o.IPRateLimit},
		{"AUTH_IDENTIFIER_RATE", &o.IdentifierRateLimit},
		{"AUTH_MFA_ENROLL_RATE", &o.MFAEnrollmentRateLimit},
	} {
		if value, ok := c.Lookup(rule.prefix + "_ALGORITHM"); ok {
			rule.policy.Algorithm = ratelimiter.Algorithm(value)
		}
		for _, field := range []struct {
			// suffix names an integral policy setting.
			suffix string
			// destination receives a parsed whole number.
			destination *int64
		}{{"LIMIT", &rule.policy.Limit}, {"BURST", &rule.policy.Burst}} {
			key := rule.prefix + "_" + field.suffix
			if value, ok := c.Lookup(key); ok {
				number, err := strconv.ParseInt(value, 10, 64)
				if err != nil {
					return fmt.Errorf("%s: %w", key, err)
				}
				*field.destination = number
			}
		}
		if value, ok := c.Lookup(rule.prefix + "_PERIOD"); ok {
			period, err := time.ParseDuration(value)
			if err != nil {
				return fmt.Errorf("%s_PERIOD: %w", rule.prefix, err)
			}
			rule.policy.Period = period
		}
		policy, err := rule.policy.Normalize()
		if err != nil {
			return fmt.Errorf("%s policy: %w", rule.prefix, err)
		}
		*rule.policy = policy
	}
	return nil
}
