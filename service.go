package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-hypercube/go-hypercube/database/sqltime"
	"github.com/go-hypercube/go-hypercube/session"
	"github.com/google/uuid"
)

// Service coordinates authentication policy, transactional records, and message delivery.
type Service struct {
	// options holds configuration copied at construction.
	options Options
	// store owns authoritative authentication records.
	store Store
	// rates contains reusable admission backends independent of auth transactions.
	rates rateLimiters
	// hashSlots limits concurrent expensive password operations.
	hashSlots chan struct{}
	// dummyHash supports password checks for unknown identifiers.
	dummyHash string
}

// NewService validates dependencies and constructs a service without starting workers.
func NewService(options Options, store Store) (*Service, error) {
	if err := options.validate(); err != nil {
		return nil, err
	}
	if err := options.validateNotifications(); err != nil {
		return nil, err
	}
	if nilValue(store) {
		return nil, fmt.Errorf("auth: store required")
	}
	translator, err := withAuthTranslations(options.Translator)
	if err != nil {
		return nil, err
	}
	options.Translator = translator
	if options.Hasher == nil {
		options.Hasher = Argon2id{}
	}
	if options.AccessTokens == nil {
		options.AccessTokens = session.RandomTokens{}
	}
	options = cloneOptions(options)
	rates, err := options.newRateLimiters()
	if err != nil {
		return nil, err
	}
	s := &Service{options: options, store: store, rates: rates, hashSlots: make(chan struct{}, options.HashConcurrency)}
	dummy, e := randomToken()
	if e != nil {
		return nil, e
	}
	s.dummyHash, e = options.Hasher.Hash(context.Background(), dummy)
	if e != nil {
		return nil, e
	}
	return s, nil
}

// cloneOptions copies mutable configuration collections.
func cloneOptions(o Options) Options {
	o.BaseURL = strings.TrimSuffix(o.BaseURL, "/")
	keys := map[string][]byte{}
	for k, v := range o.Keys {
		keys[k] = append([]byte(nil), v...)
	}
	o.Keys = keys
	providers := map[string]ExternalProvider{}
	for k, v := range o.Providers {
		providers[k] = v
	}
	o.Providers = providers
	o.MobileRedirects = append([]string(nil), o.MobileRedirects...)
	return o
}

// now returns the configured clock in UTC at database timestamp precision.
func (s *Service) now() time.Time { return sqltime.Normalize(s.options.Clock()) }

// event publishes detached metadata after the authentication outcome is known.
func (s *Service) event(ctx context.Context, name, userID, sessionID, method string) {
	if s.options.Events != nil {
		_ = s.options.Events.Publish(ctx, Event{name, userID, sessionID, method, s.now()})
	}
}

// mutate commits expected failures, including attempt increments and revocation
// after refresh replay. Unexpected storage failures roll back the transaction.
func (s *Service) mutate(ctx context.Context, fn func(Repository) error) error {
	var outcome error
	err := s.store.Transact(ctx, func(r Repository) error {
		outcome = fn(r)
		for _, expected := range []error{ErrInvalidCredentials, ErrInvalidChallenge, ErrUnauthenticated, ErrForbidden, ErrConflict, ErrRateLimited, ErrInvalidInput, ErrDisabled, ErrLastMethod, ErrNotFound} {
			if errors.Is(outcome, expected) {
				return nil
			}
		}
		return outcome
	})
	if err != nil {
		return err
	}
	return outcome
}

// User retrieves an account by its internal ID.
func (s *Service) User(ctx context.Context, id string) (telemetryResult0 User, telemetryResult1 error) {
	ctx, telemetryFinish := s.beginTelemetry(ctx, "User")
	defer telemetryFinish(&telemetryResult1, nil)

	var out User
	e := s.store.Transact(ctx, func(r Repository) error { var e error; out, e = r.GetUser(id); return e })
	return out, e
}

// Identifiers lists identifiers belonging to an account.
func (s *Service) Identifiers(ctx context.Context, id string) (telemetryResult0 []Identifier, telemetryResult1 error) {
	ctx, telemetryFinish := s.beginTelemetry(ctx, "Identifiers")
	defer telemetryFinish(&telemetryResult1, nil)

	var out []Identifier
	e := s.store.Transact(ctx, func(r Repository) error { var e error; out, e = r.Identifiers(id); return e })
	return out, e
}

// Cleanup removes expired authentication records using the configured clock.
func (s *Service) Cleanup(ctx context.Context) (telemetryResult0 error) {
	ctx, telemetryFinish := s.beginTelemetry(ctx, "Cleanup")
	defer telemetryFinish(&telemetryResult0, nil)

	return s.store.Cleanup(ctx, s.now())
}

// kindEnabled reports whether the identifier channel is configured.
func (s *Service) kindEnabled(kind IdentifierKind) bool {
	return kind == Email && s.options.Email || kind == Phone && s.options.Phone
}

// hash bounds password hashing concurrency and honors cancellation.
func (s *Service) hash(ctx context.Context, password string) (string, error) {
	select {
	case s.hashSlots <- struct{}{}:
		defer func() { <-s.hashSlots }()
	case <-ctx.Done():
		return "", ctx.Err()
	}
	return s.options.Hasher.Hash(ctx, password)
}

// verifyPassword bounds password verification concurrency and honors cancellation.
func (s *Service) verifyPassword(ctx context.Context, password, hash string) (bool, error) {
	if len(password) > 512 {
		return false, ErrInvalidCredentials
	}
	select {
	case s.hashSlots <- struct{}{}:
		defer func() { <-s.hashSlots }()
	case <-ctx.Done():
		return false, ctx.Err()
	}
	return s.options.Hasher.Verify(ctx, password, hash)
}

// challenge persists bounded flow state and returns its challenge token.
func (s *Service) challenge(r Repository, purpose, userID, proof string, payload any) (token string, expiresAt time.Time, err error) {
	token, e := randomToken()
	if e != nil {
		return "", time.Time{}, e
	}
	b, e := json.Marshal(payload)
	if e != nil {
		return "", time.Time{}, e
	}
	c := Challenge{ID: digest(token), Purpose: purpose, UserID: userID, Payload: string(b), ExpiresAt: sqltime.Normalize(s.now().Add(s.options.ChallengeLifetime))}
	if proof != "" {
		c.SecretHash = s.proof(c.ID + ":" + proof)
	}
	if err := r.SaveChallenge(c); err != nil {
		return "", time.Time{}, err
	}
	return token, c.ExpiresAt, nil
}

// readChallenge loads a challenge only when its purpose and expiry are valid.
func (s *Service) readChallenge(r Repository, token, purpose string) (Challenge, error) {
	c, e := r.GetChallenge(digest(token))
	if errors.Is(e, ErrNotFound) {
		return c, ErrInvalidChallenge
	}
	if e != nil {
		return c, e
	}
	if c.Purpose != purpose || !c.ExpiresAt.After(s.now()) || c.Attempts >= s.options.ChallengeAttempts {
		return c, ErrInvalidChallenge
	}
	return c, nil
}

// checkCode verifies a challenge code and records failed attempts.
func (s *Service) checkCode(r Repository, c *Challenge, code string) error {
	if s.verifyProof(c.ID+":"+code, c.SecretHash) {
		return nil
	}
	c.Attempts++
	if e := r.SaveChallenge(*c); e != nil {
		return e
	}
	return ErrInvalidChallenge
}

// identityPayload stores a pending registration or identifier change.
type identityPayload struct {
	// Kind selects the identifier channel.
	Kind IdentifierKind
	// Value contains the normalized destination; OldID optionally identifies the replacement target.
	Value, OldID string
}

// BeginRegistration starts identifier verification for a new account.
func (s *Service) BeginRegistration(ctx context.Context, kind IdentifierKind, value, ip string) (telemetryResult0 string, telemetryResult1 error) {
	ctx, telemetryFinish := s.beginTelemetry(ctx, "BeginRegistration")

	defer telemetryFinish(&telemetryResult1, nil)

	if !s.options.Registration || !s.kindEnabled(kind) {
		return "", ErrDisabled
	}
	value, e := Normalize(kind, value)
	if e != nil {
		return "", e
	}
	if s.options.BeforeRegister != nil {
		if e = s.options.BeforeRegister(ctx, kind, value); e != nil {
			return "", e
		}
	}
	if e = s.loginLimits(ctx, identifierID(kind, value), ip); e != nil {
		return "", e
	}
	if e = limit(ctx, s.rates.resend, "send:"+identifierID(kind, value)); e != nil {
		return "", e
	}
	code, e := randomCode()
	if e != nil {
		return "", e
	}
	var token string
	var expiresAt time.Time
	var deliver bool
	e = s.mutate(ctx, func(r Repository) error {
		token, expiresAt, deliver = "", time.Time{}, false
		_, e := r.GetIdentifier(identifierID(kind, value))
		if e != nil && !errors.Is(e, ErrNotFound) {
			return e
		}
		deliver = errors.Is(e, ErrNotFound)
		token, expiresAt, e = s.challenge(r, "register", "", code, identityPayload{Kind: kind, Value: value})
		return e
	})
	if e != nil {
		return "", e
	}
	m := Message{Kind: kind, To: value, Purpose: "registration", Code: code}
	if e = s.queueNotification(ctx, registrationNotification{s.notificationContent(ctx, m)}, m, expiresAt, !deliver); e != nil {
		return "", e
	}
	return token, nil
}

// CompleteRegistration consumes verified registration proof and begins authentication.
func (s *Service) CompleteRegistration(ctx context.Context, token, code, password string, options LoginOptions) (telemetryResult0 Result, telemetryResult1 error) {
	ctx, telemetryFinish := s.beginTelemetry(ctx, "CompleteRegistration")
	defer telemetryFinish(&telemetryResult1, nil)

	if !s.options.Registration {
		return Result{}, ErrDisabled
	}
	if !validPassword(password) {
		return Result{}, ErrInvalidInput
	}
	if e := s.validLoginOptions(options); e != nil {
		return Result{}, e
	}
	// Check challenge before doing expensive password hashing, then check it again
	// in the creation transaction to exclude concurrent consumption.
	var payload identityPayload
	e := s.mutate(ctx, func(r Repository) error {
		c, e := s.readChallenge(r, token, "register")
		if e != nil {
			return e
		}
		if e = s.checkCode(r, &c, code); e != nil {
			return e
		}
		return json.Unmarshal([]byte(c.Payload), &payload)
	})
	if e != nil {
		return Result{}, e
	}
	if !s.kindEnabled(payload.Kind) {
		return Result{}, ErrDisabled
	}
	hash, e := s.hash(ctx, password)
	if e != nil {
		return Result{}, e
	}
	var result Result
	e = s.mutate(ctx, func(r Repository) error {
		c, e := s.readChallenge(r, token, "register")
		if e != nil {
			return e
		}
		if !s.verifyProof(c.ID+":"+code, c.SecretHash) {
			return ErrInvalidChallenge
		}
		if _, e = r.GetIdentifier(identifierID(payload.Kind, payload.Value)); e == nil {
			return ErrInvalidChallenge
		} else if !errors.Is(e, ErrNotFound) {
			return e
		}
		now := s.now()
		user := User{ID: uuid.NewString(), CreatedAt: now, UpdatedAt: now}
		if e = r.SaveUser(user); e != nil {
			return e
		}
		if e = r.SaveIdentifier(Identifier{identifierID(payload.Kind, payload.Value), user.ID, payload.Kind, payload.Value, sqltime.Pointer(now)}); e != nil {
			return e
		}
		if e = r.SavePassword(Password{user.ID, hash, now}); e != nil {
			return e
		}
		if e = r.DeleteChallenge(c.ID); e != nil {
			return e
		}
		result, e = s.finishPrimary(ctx, r, user, "password", options)
		return e
	})
	if e == nil {
		s.event(ctx, "registered", resultUser(result), "", "password")
	}
	return result, e
}

// resultUser extracts a result's account ID when authentication is complete.
func resultUser(r Result) string {
	if r.Principal != nil {
		return r.Principal.UserID
	}
	return ""
}

// Login verifies credentials and starts the configured login or MFA flow.
func (s *Service) Login(ctx context.Context, kind IdentifierKind, value, password string, options LoginOptions) (telemetryResult0 Result, telemetryResult1 error) {
	ctx, telemetryFinish := s.beginTelemetry(ctx, "Login")
	defer telemetryFinish(&telemetryResult1, nil)

	if !s.kindEnabled(kind) {
		return Result{}, ErrDisabled
	}
	if e := s.validLoginOptions(options); e != nil {
		return Result{}, e
	}
	normalized, e := Normalize(kind, value)
	if e != nil {
		return Result{}, ErrInvalidCredentials
	}
	if e = s.loginLimits(ctx, identifierID(kind, normalized), options.IP); e != nil {
		return Result{}, e
	}
	var account Password
	var user User
	found := false
	e = s.mutate(ctx, func(r Repository) error {
		found = false
		identifier, e := r.GetIdentifier(identifierID(kind, normalized))
		if errors.Is(e, ErrNotFound) {
			return nil
		}
		if e != nil {
			return e
		}
		user, e = r.GetUser(identifier.UserID)
		if e != nil {
			return e
		}
		account, e = r.GetPassword(user.ID)
		if errors.Is(e, ErrNotFound) {
			return nil
		}
		if e != nil {
			return e
		}
		found = true
		return nil
	})
	if e != nil {
		return Result{}, e
	}
	encoded := s.dummyHash
	if found {
		encoded = account.Hash
	}
	valid, e := s.verifyPassword(ctx, password, encoded)
	if e != nil {
		return Result{}, e
	}
	if !found || !valid || user.DisabledAt != nil {
		s.event(ctx, "login_failed", "", "", "password")
		return Result{}, ErrInvalidCredentials
	}
	if s.options.AllowLogin != nil {
		if e = s.options.AllowLogin(ctx, user); e != nil {
			return Result{}, ErrForbidden
		}
	}
	replacement := account.Hash
	if s.options.Hasher.NeedsRehash(account.Hash) {
		replacement, e = s.hash(ctx, password)
		if e != nil {
			return Result{}, e
		}
	}
	var result Result
	e = s.mutate(ctx, func(r Repository) error {
		identifier, err := r.GetIdentifier(identifierID(kind, normalized))
		if errors.Is(err, ErrNotFound) {
			return ErrInvalidCredentials
		}
		if err != nil {
			return err
		}
		if identifier.UserID != user.ID {
			return ErrInvalidCredentials
		}
		current, e := r.GetPassword(user.ID)
		if e != nil {
			return e
		}
		if current.Hash != account.Hash {
			return ErrInvalidCredentials
		}
		currentUser, e := r.GetUser(user.ID)
		if e != nil {
			return e
		}
		if currentUser.DisabledAt != nil {
			return ErrInvalidCredentials
		}
		if replacement != current.Hash {
			current.Hash = replacement
			if e = r.SavePassword(current); e != nil {
				return e
			}
		}
		result, e = s.finishPrimary(ctx, r, currentUser, "password", options)
		return e
	})
	if e == nil {
		s.event(ctx, "primary_authenticated", user.ID, "", "password")
	}
	return result, e
}

// BeginPasswordReset queues recovery proof without exposing account existence.
func (s *Service) BeginPasswordReset(ctx context.Context, kind IdentifierKind, value, ip string) (telemetryResult0 string, telemetryResult1 error) {
	ctx, telemetryFinish := s.beginTelemetry(ctx, "BeginPasswordReset")

	defer telemetryFinish(&telemetryResult1, nil)

	if !s.kindEnabled(kind) {
		return "", ErrDisabled
	}
	value, e := Normalize(kind, value)
	if e != nil {
		return "", e
	}
	if e = s.loginLimits(ctx, identifierID(kind, value), ip); e != nil {
		return "", e
	}
	if e = limit(ctx, s.rates.resend, "send:"+identifierID(kind, value)); e != nil {
		return "", e
	}
	code, e := randomCode()
	if e != nil {
		return "", e
	}
	var token string
	var expiresAt time.Time
	var send bool
	e = s.mutate(ctx, func(r Repository) error {
		token, expiresAt, send = "", time.Time{}, false
		userID := ""
		identifier, e := r.GetIdentifier(identifierID(kind, value))
		if e == nil {
			user, e := r.GetUser(identifier.UserID)
			if e != nil {
				return e
			}
			_, e = r.GetPassword(user.ID)
			if e != nil && !errors.Is(e, ErrNotFound) {
				return e
			}
			if e == nil && user.DisabledAt == nil {
				userID = user.ID
				send = true
			}
		} else if !errors.Is(e, ErrNotFound) {
			return e
		}
		token, expiresAt, e = s.challenge(r, "reset", userID, code, identityPayload{Kind: kind, Value: value})
		return e
	})
	if e != nil {
		return "", e
	}
	m := Message{Kind: kind, To: value, Purpose: "password reset", Code: code}
	if e = s.queueNotification(ctx, passwordResetNotification{s.notificationContent(ctx, m)}, m, expiresAt, !send); e != nil {
		return "", e
	}
	return token, nil
}

// ResetPassword consumes recovery proof, changes the password, and revokes existing grants.
func (s *Service) ResetPassword(ctx context.Context, token, code, password string) (telemetryResult0 error) {
	ctx, telemetryFinish := s.beginTelemetry(ctx, "ResetPassword")
	defer telemetryFinish(&telemetryResult0, nil)

	if !validPassword(password) {
		return ErrInvalidInput
	}
	e := s.mutate(ctx, func(r Repository) error {
		c, e := s.readChallenge(r, token, "reset")
		if e != nil {
			return e
		}
		if e = s.checkCode(r, &c, code); e != nil {
			return e
		}
		if c.UserID == "" {
			return ErrInvalidChallenge
		}
		return nil
	})
	if e != nil {
		return e
	}
	hash, e := s.hash(ctx, password)
	if e != nil {
		return e
	}
	var userID string
	e = s.mutate(ctx, func(r Repository) error {
		c, e := s.readChallenge(r, token, "reset")
		if e != nil {
			return e
		}
		if c.UserID == "" || !s.verifyProof(c.ID+":"+code, c.SecretHash) {
			return ErrInvalidChallenge
		}
		user, e := r.GetUser(c.UserID)
		if e != nil {
			return e
		}
		if user.DisabledAt != nil {
			return ErrInvalidChallenge
		}
		// Recovery remains tied to the current owner of the verified identifier.
		var payload identityPayload
		if e = json.Unmarshal([]byte(c.Payload), &payload); e != nil {
			return e
		}
		identifier, e := r.GetIdentifier(identifierID(payload.Kind, payload.Value))
		if errors.Is(e, ErrNotFound) {
			return ErrInvalidChallenge
		}
		if e != nil {
			return e
		}
		if identifier.UserID != user.ID {
			return ErrInvalidChallenge
		}
		if _, e = r.GetPassword(user.ID); e != nil {
			return e
		}
		if e = r.SavePassword(Password{user.ID, hash, s.now()}); e != nil {
			return e
		}
		if e = s.revokeAll(r, user.ID); e != nil {
			return e
		}
		userID = user.ID
		return r.DeleteChallenge(c.ID)
	})
	if e == nil {
		s.event(ctx, "password_reset", userID, "", "password")
	}
	return e
}
