package auth

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path"
	"reflect"
	"strings"
	"time"

	"github.com/go-hypercube/go-hypercube/appkey"

	"github.com/go-hypercube/go-hypercube/observe"

	"github.com/go-hypercube/go-hypercube/i18n"
	notification "github.com/go-hypercube/hypercube-notification"

	"github.com/go-hypercube/go-hypercube/event"
	"github.com/go-hypercube/go-hypercube/ratelimiter"
	"github.com/go-hypercube/go-hypercube/session"
)

// Options configures first-party authentication; start with DefaultOptions.
type Options struct {
	// Instrumentation receives value-only operation telemetry; nil disables standalone observation.
	Instrumentation observe.Instrumentation
	// Translator configures standalone services; plugin services inherit the application translator.
	Translator *i18n.Translator
	// Sessions stores API data under authenticated grant IDs; the plugin defaults to app.Sessions().
	Sessions *session.Provider
	// AccessTokens optionally issues JWT or custom access credentials. Refresh tokens remain opaque.
	AccessTokens session.TokenStrategy
	// Email and Phone enable identifiers; Registration permits signup; Web and API mount routes; UI enables built-in screens.
	Email, Phone, Registration, Web, API, UI bool
	// MFA selects the default second-factor policy.
	MFA MFAMode
	// Issuer labels TOTP accounts; BaseURL identifies the public origin; WebPrefix and APIPrefix mount routes; LoginRedirect follows browser login.
	Issuer, BaseURL, WebPrefix, APIPrefix, LoginRedirect string
	// SessionLifetime and RememberLifetime bound browser grants; AccessLifetime and RefreshLifetime bound API credentials.
	SessionLifetime, RememberLifetime, AccessLifetime, RefreshLifetime time.Duration
	// ChallengeLifetime bounds challenges; RecentLifetime bounds reauthentication; ResendCooldown throttles delivery.
	ChallengeLifetime, RecentLifetime, ResendCooldown time.Duration
	// ChallengeAttempts bounds failed proofs per challenge, independently of rate policies.
	ChallengeAttempts int
	// HashConcurrency limits expensive password hashes per process.
	HashConcurrency int
	// IPRateLimit bounds source requests using a core rate limiter policy.
	IPRateLimit ratelimiter.Policy
	// IdentifierRateLimit bounds attempts for each login identity or account.
	IdentifierRateLimit ratelimiter.Policy
	// MFAEnrollmentRateLimit bounds enrollment confirmation attempts per account.
	MFAEnrollmentRateLimit ratelimiter.Policy
	// EncryptionKeys encrypts retained state using the auth-encryption purpose.
	EncryptionKeys appkey.Set
	// ProofKeys authenticates challenge proofs using the auth-proof purpose.
	ProofKeys appkey.Set
	// Keys contains base64-decoded, random 32-byte keys. Keep old keys while their
	// encrypted records remain live. ActiveKey selects the key used for new data.
	Keys map[string][]byte
	// ActiveKey selects the key used for new encrypted state and proofs.
	ActiveKey string
	// Store overrides the plugin's default SQL authentication store.
	Store Store
	// NewRateLimiter is required and constructs each namespaced rule once per service.
	// It must preserve policy and support concurrent construction when shared by services.
	// The caller owns driver migrations, cleanup, clients, and database pools.
	NewRateLimiter func(namespace string, policy ratelimiter.Policy) (ratelimiter.Limiter, error)
	// Hasher overrides the default Argon2id password hasher.
	Hasher PasswordHasher
	// Notifications prepares and submits auth messages through encrypted channel jobs.
	Notifications NotificationQueue
	// MailTemplate optionally customizes the subject and plain-text body only.
	MailTemplate func(Message) (subject, body string)
	// SMSTemplate optionally customizes the SMS body only.
	SMSTemplate func(Message) string
	// Providers maps route names to external identity adapters.
	Providers map[string]ExternalProvider
	// MobileRedirects lists exact allowed app callback URLs.
	MobileRedirects []string
	// Clock supplies the record and proof clock; defaults to time.Now. Rate drivers own their clocks.
	Clock func() time.Time
	// ClientIP extracts the source used for rate limits; configure trusted proxies explicitly.
	ClientIP func(*http.Request) string
	// RequireMFA can require a second factor for individual users.
	RequireMFA func(context.Context, User) bool
	// AllowLogin can reject login for application-specific policy reasons.
	AllowLogin func(context.Context, User) error
	// BeforeRegister can reject registration before account creation.
	BeforeRegister func(context.Context, IdentifierKind, string) error
	// Events publishes safe auth metadata; nil disables standalone observation.
	Events *event.Client
	// Views overrides the built-in browser screens.
	Views ViewRenderer
	// Respond overrides structured HTTP responses.
	Respond ResponseFunc
}

// DefaultOptions returns enabled email, web, and API authentication with bounded lifetimes.
func DefaultOptions() Options {
	return Options{
		Email: true, Registration: true, Web: true, API: true, MFA: MFADisabled,
		Issuer: "Hypercube", WebPrefix: "/auth", APIPrefix: "/api/auth", LoginRedirect: "/",
		SessionLifetime: 2 * time.Hour, RememberLifetime: 30 * 24 * time.Hour,
		AccessLifetime: 15 * time.Minute, RefreshLifetime: 30 * 24 * time.Hour,
		ChallengeLifetime: 10 * time.Minute, RecentLifetime: 5 * time.Minute,
		ResendCooldown:    time.Minute,
		ChallengeAttempts: 5, HashConcurrency: 4,
		IPRateLimit:            ratelimiter.Policy{Algorithm: ratelimiter.FixedWindow, Limit: 30, Period: time.Minute},
		IdentifierRateLimit:    ratelimiter.Policy{Algorithm: ratelimiter.FixedWindow, Limit: 5, Period: time.Minute},
		MFAEnrollmentRateLimit: ratelimiter.Policy{Algorithm: ratelimiter.FixedWindow, Limit: 5, Period: time.Minute},
		Clock:                  time.Now, Providers: map[string]ExternalProvider{},
		ClientIP: func(r *http.Request) string {
			host, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				return r.RemoteAddr
			}
			return host
		},
	}
}

// validate rejects incomplete or inconsistent authentication configuration.
func (o Options) validate() error {
	if o.NewRateLimiter == nil {
		return fmt.Errorf("%w: rate limiter factory required", ErrInvalidInput)
	}
	for _, rule := range o.rateLimitRules() {
		if _, err := rule.policy.Normalize(); err != nil {
			return fmt.Errorf("auth: %s policy: %w", rule.namespace, err)
		}
	}
	for name, value := range map[string]any{"hasher": o.Hasher, "store": o.Store, "views": o.Views, "access tokens": o.AccessTokens} {
		if value != nil && nilValue(value) {
			return fmt.Errorf("%w: nil %s", ErrInvalidInput, name)
		}
	}
	if o.MFA != MFADisabled && o.MFA != MFAOptional && o.MFA != MFARequired {
		return fmt.Errorf("%w: MFA mode", ErrInvalidInput)
	}
	if o.RequireMFA != nil && o.MFA == MFADisabled {
		return fmt.Errorf("%w: MFA policy requires optional or required mode", ErrInvalidInput)
	}
	if o.Issuer == "" || o.Clock == nil || o.ClientIP == nil {
		return fmt.Errorf("%w: issuer, clock and client IP resolver required", ErrInvalidInput)
	}
	for _, d := range []time.Duration{o.SessionLifetime, o.RememberLifetime, o.AccessLifetime, o.RefreshLifetime, o.ChallengeLifetime, o.RecentLifetime, o.ResendCooldown} {
		if d <= 0 {
			return fmt.Errorf("%w: lifetimes must be positive", ErrInvalidInput)
		}
	}
	if o.AccessLifetime > o.RefreshLifetime || o.ChallengeAttempts < 1 || o.HashConcurrency < 1 {
		return fmt.Errorf("%w: invalid limits", ErrInvalidInput)
	}
	if !o.EncryptionKeys.Valid() && !o.ProofKeys.Valid() && len(o.Keys[o.ActiveKey]) != 32 {
		return fmt.Errorf("%w: active 32-byte authentication key required", ErrInvalidInput)
	}
	if o.EncryptionKeys.Valid() != o.ProofKeys.Valid() {
		return fmt.Errorf("%w: encryption and proof keys must be supplied together", ErrInvalidInput)
	}
	for id, key := range o.Keys {
		if id == "" || len(id) > 64 || strings.ContainsAny(id, ".:") || len(key) != 32 {
			return fmt.Errorf("%w: invalid keyring", ErrInvalidInput)
		}
	}
	if o.deliveryRequired() && o.Notifications != nil && nilValue(o.Notifications) {
		return fmt.Errorf("%w: nil notification queue", ErrInvalidInput)
	}
	if hasher, ok := o.Hasher.(interface{ Validate() error }); ok {
		if e := hasher.Validate(); e != nil {
			return e
		}
	}
	for _, p := range []string{o.WebPrefix, o.APIPrefix} {
		if !strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") || path.Clean(p) != p || strings.ContainsAny(p, "{}?#%\\ \r\n\t") || strings.HasPrefix(p, "//") {
			return fmt.Errorf("%w: route prefix", ErrInvalidInput)
		}
	}
	if o.WebPrefix == o.APIPrefix || strings.HasPrefix(o.WebPrefix, o.APIPrefix+"/") || strings.HasPrefix(o.APIPrefix, o.WebPrefix+"/") {
		return fmt.Errorf("%w: overlapping route prefixes", ErrInvalidInput)
	}
	if !safeRelative(o.LoginRedirect) {
		return fmt.Errorf("%w: login redirect", ErrInvalidInput)
	}
	if len(o.Providers) > 0 {
		u, e := url.Parse(o.BaseURL)
		if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
			return fmt.Errorf("%w: OAuth requires an HTTPS origin BaseURL", ErrInvalidInput)
		}
	}
	for name, p := range o.Providers {
		if name == "" || strings.ContainsAny(name, "/ .{}?#%\\\r\n\t") || nilValue(p) {
			return fmt.Errorf("%w: provider name", ErrInvalidInput)
		}
		if err := p.Validate(); err != nil {
			return fmt.Errorf("provider %s: %w", name, err)
		}
	}
	for _, redirect := range o.MobileRedirects {
		u, e := url.Parse(redirect)
		if e != nil || u.Scheme == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.Scheme == "http" || u.Opaque != "" || !strings.HasPrefix(u.Path, "/") || u.Scheme == "file" || u.Scheme == "data" || u.Scheme == "javascript" || u.Scheme == "https" && u.Host == "" {
			return fmt.Errorf("%w: mobile redirect", ErrInvalidInput)
		}
	}
	return nil
}

// nilValue detects nil values hidden inside interface values.
func nilValue(v any) bool {
	if v == nil {
		return true
	}
	value := reflect.ValueOf(v)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	}
	return false
}

// safeRelative accepts only local absolute-path redirect targets.
func safeRelative(s string) bool {
	u, e := url.Parse(s)
	return e == nil && strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//") && !strings.ContainsAny(s, "\\\r\n") && u.Host == "" && u.Scheme == ""
}

// deliveryRequired reports whether enabled identifier flows need notification facilities.
func (o Options) deliveryRequired() bool { return o.Email || o.Phone }

// deliveryChannels returns exactly the enabled outbound identifier adapters.
func (o Options) deliveryChannels() []notification.ChannelID {
	var channels []notification.ChannelID
	if o.Email {
		channels = append(channels, notification.ChannelMail)
	}
	if o.Phone {
		channels = append(channels, notification.ChannelSMS)
	}
	return channels
}

// validateNotifications checks readiness only when outbound delivery is enabled.
func (o Options) validateNotifications() error {
	if !o.deliveryRequired() {
		return nil
	}
	if nilValue(o.Notifications) {
		return fmt.Errorf("%w: notification queue required", ErrUnavailable)
	}
	if err := o.Notifications.ValidateQueue(o.deliveryChannels()...); err != nil {
		return &notificationDependencyError{cause: err}
	}
	return nil
}

// notificationDependencyError preserves readiness identities behind a safe startup description.
type notificationDependencyError struct {
	// cause is retained without formatting collaborator details.
	cause error
}

// Error returns a fixed auth readiness description.
func (*notificationDependencyError) Error() string { return "auth: notification queue unavailable" }

// Unwrap preserves both auth availability and underlying readiness identities.
func (e *notificationDependencyError) Unwrap() []error { return []error{ErrUnavailable, e.cause} }
