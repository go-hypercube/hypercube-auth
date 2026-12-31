package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/go-hypercube/go-hypercube/cmd"

	"github.com/go-hypercube/go-hypercube/appkey"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// TestReencryptKeysSQLite validates real retained-state rotation and failure handling.
func TestReencryptKeysSQLite(t *testing.T) { f := newFixture(t, nil); exerciseKeyRotation(t, f.store) }

// exerciseKeyRotation runs the same ciphertext-maintenance contract on each SQL dialect.
func exerciseKeyRotation(t *testing.T, store *SQLStore) {
	t.Helper()
	ctx := t.Context()
	oldMaster := bytes.Repeat([]byte{1}, 32)
	newMaster := bytes.Repeat([]byte{2}, 32)
	oldRing, e := appkey.New(oldMaster)
	require.NoError(t, e)
	newRing, e := appkey.New(newMaster, oldMaster)
	require.NoError(t, e)
	old := &Service{}
	old.options.EncryptionKeys, e = oldRing.Derive("auth-encryption")
	require.NoError(t, e)
	old.options.ProofKeys, e = oldRing.Derive("auth-proof")
	require.NoError(t, e)
	current := &Service{store: store}
	current.options.Clock = time.Now
	current.options.EncryptionKeys, e = newRing.Derive("auth-encryption")
	require.NoError(t, e)
	current.options.ProofKeys, e = newRing.Derive("auth-proof")
	require.NoError(t, e)
	id := uuid.NewString()
	challengeID := uuid.NewString()
	now := time.Now().UTC()
	secret, e := old.encrypt("PRIVATE-TOTP", "totp:"+id)
	require.NoError(t, e)
	verifier, e := old.encrypt("PRIVATE-VERIFIER", "oauth-verifier:nonce")
	require.NoError(t, e)
	code, e := old.encrypt("PRIVATE-CODE", "oauth-code:"+challengeID)
	require.NoError(t, e)
	p, e := json.Marshal(oauthPayload{Nonce: "nonce", Verifier: verifier, Code: code})
	require.NoError(t, e)
	proof := old.proof("private-proof")
	require.NoError(t, store.Transact(ctx, func(r Repository) error {
		if e := r.SaveUser(User{ID: id, CreatedAt: now, UpdatedAt: now}); e != nil {
			return e
		}
		if e := r.SaveFactor(Factor{ID: id, Secret: secret, Confirmed: true, LastStep: 42}); e != nil {
			return e
		}
		return r.SaveChallenge(Challenge{ID: challengeID, UserID: id, Purpose: "oauth", SecretHash: proof, Payload: string(p), ExpiresAt: now.Add(time.Hour), Attempts: 2})
	}))
	t.Cleanup(func() {
		for _, q := range []string{"DELETE FROM auth_challenges WHERE public_id=?", "DELETE FROM auth_factors WHERE user_id=(SELECT id FROM auth_users WHERE public_id=?)", "DELETE FROM auth_users WHERE public_id=?"} {
			arg := id
			if q == "DELETE FROM auth_challenges WHERE public_id=?" {
				arg = challengeID
			}
			_, err := store.DB.ExecContext(context.Background(), store.Dialect.Bind(q), arg)
			require.NoError(t, err)
		}
	})
	dry, e := current.ReencryptKeys(ctx, ReencryptOptions{DryRun: true, BatchSize: 1})
	require.NoError(t, e)
	require.EqualValues(t, 2, dry.WouldUpdate)
	require.Zero(t, dry.Updated)
	require.EqualValues(t, 1, dry.PreviousProofs)
	require.NoError(t, store.Transact(ctx, func(r Repository) error {
		factor, e := r.GetFactor(id)
		require.NoError(t, e)
		require.Equal(t, secret, factor.Secret)
		return nil
	}))
	report, e := current.ReencryptKeys(ctx, ReencryptOptions{BatchSize: 1})
	require.NoError(t, e)
	require.EqualValues(t, 2, report.Updated)
	require.EqualValues(t, 1, report.PreviousProofs)
	activeOnly, e := appkey.New(newMaster)
	require.NoError(t, e)
	reader := &Service{}
	reader.options.EncryptionKeys, e = activeOnly.Derive("auth-encryption")
	require.NoError(t, e)
	require.NoError(t, store.Transact(ctx, func(r Repository) error {
		factor, e := r.GetFactor(id)
		require.NoError(t, e)
		require.True(t, factor.Confirmed)
		require.EqualValues(t, 42, factor.LastStep)
		value, e := reader.decrypt(factor.Secret, "totp:"+id)
		require.NoError(t, e)
		require.Equal(t, "PRIVATE-TOTP", value)
		c, e := r.GetChallenge(challengeID)
		require.NoError(t, e)
		require.Equal(t, proof, c.SecretHash)
		require.Equal(t, 2, c.Attempts)
		var payload oauthPayload
		require.NoError(t, json.Unmarshal([]byte(c.Payload), &payload))
		value, e = reader.decrypt(payload.Verifier, "oauth-verifier:nonce")
		require.NoError(t, e)
		require.Equal(t, "PRIVATE-VERIFIER", value)
		value, e = reader.decrypt(payload.Code, "oauth-code:"+challengeID)
		require.NoError(t, e)
		require.Equal(t, "PRIVATE-CODE", value)
		return nil
	}))
	again, e := current.ReencryptKeys(ctx, ReencryptOptions{})
	require.NoError(t, e)
	require.Zero(t, again.Updated)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, e = current.ReencryptKeys(canceled, ReencryptOptions{})
	require.ErrorIs(t, e, context.Canceled)
	_, e = current.ReencryptKeys(ctx, ReencryptOptions{BatchSize: 1001})
	require.ErrorIs(t, e, ErrInvalidInput)
	// Different purpose keys must never authenticate one another's proof envelopes.
	require.True(t, current.verifyProof("private-proof", proof))
	require.False(t, reader.verifyProof("private-proof", proof))
}

// rotationTestStore captures maintenance options without requiring SQL.
type rotationTestStore struct {
	// Store provides unrelated storage methods that these tests never call.
	Store
	// options captures validated, defaulted operation bounds.
	options ReencryptOptions
	// proof supplies an optional retained proof for the service transform.
	proof string
	// err simulates a private collaborator failure.
	err error
}

// ReencryptKeys records the service contract and optionally validates one proof.
func (s *rotationTestStore) ReencryptKeys(ctx context.Context, transform KeyRotationTransform, options ReencryptOptions) (ReencryptReport, error) {
	s.options = options
	if _, ok := ctx.Deadline(); !ok {
		return ReencryptReport{}, errors.New("deadline missing")
	}
	if s.proof != "" {
		_, _, err := transform("proof", "unused", s.proof)
		return ReencryptReport{}, err
	}
	return ReencryptReport{}, s.err
}

// TestReencryptCommand checks the bounded API, argument validation, and Boot opt-out.
func TestReencryptCommand(t *testing.T) {
	f := newFixture(t, nil)
	store := &rotationTestStore{}
	f.s.store = store
	command := &reencryptCommand{service: f.s}
	require.Equal(t, "reencrypt-keys", command.Name())
	require.False(t, command.RequiresBoot())
	_, err := command.Run(t.Context(), cmd.NewAppForCmd(&cmd.Options{Args: []string{"--dry-run"}}))
	require.NoError(t, err)
	require.True(t, store.options.DryRun)
	require.Equal(t, 100, store.options.BatchSize)
	require.Equal(t, 2*time.Minute, store.options.Timeout)
	for _, args := range [][]string{{"--batch-size", "1001"}, {"--batch-size", "-1"}, {"--timeout", "-1s"}, {"--unknown=PRIVATE"}, {"PRIVATE"}} {
		_, err = command.Run(t.Context(), cmd.NewAppForCmd(&cmd.Options{Args: args}))
		require.ErrorIs(t, err, ErrInvalidInput)
		require.NotContains(t, err.Error(), "PRIVATE")
	}
	result, err := command.Run(t.Context(), cmd.NewAppForCmd(&cmd.Options{Args: []string{"--help"}}))
	require.NoError(t, err)
	require.Contains(t, result, "--dry-run")
	store.err = errors.New("PRIVATE collaborator failure")
	_, err = f.s.ReencryptKeys(t.Context(), ReencryptOptions{})
	require.ErrorIs(t, err, ErrUnavailable)
	require.NotContains(t, err.Error(), "PRIVATE")
}

// TestReencryptRejectsUnknownProofs prevents an apparently complete retirement report.
func TestReencryptRejectsUnknownProofs(t *testing.T) {
	f := newFixture(t, nil)
	store := &rotationTestStore{}
	f.s.store = store
	for _, proof := range []string{"missing:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "malformed", f.s.activeKeyID(false) + ":invalid"} {
		store.proof = proof
		_, err := f.s.ReencryptKeys(t.Context(), ReencryptOptions{DryRun: true})
		require.ErrorIs(t, err, ErrUnavailable)
	}
	store.proof = f.s.proof("known")
	_, err := f.s.ReencryptKeys(t.Context(), ReencryptOptions{DryRun: true})
	require.NoError(t, err)
}
