package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"strings"
	"time"

	"github.com/go-hypercube/go-hypercube/cmd"
)

// ReencryptOptions bounds explicit database key maintenance.
type ReencryptOptions struct {
	// now is the service clock snapshot used to identify live challenges.
	now time.Time
	// DryRun reports changes without persisting them.
	DryRun bool
	// BatchSize bounds memory and transaction size; zero selects 100, maximum 1000.
	BatchSize int
	// Timeout bounds the operation; zero selects two minutes.
	Timeout time.Duration
}

// ReencryptReport contains confirmed maintenance progress without record contents.
type ReencryptReport struct {
	// Scanned counts examined records in completed batches.
	Scanned int64
	// Updated counts committed ciphertext changes.
	Updated int64
	// WouldUpdate counts ciphertext changes identified during a dry run.
	WouldUpdate int64
	// PreviousProofs counts live proof hashes that still need an inactive key.
	PreviousProofs int64
}

// PartialResult permits safe progress reporting when maintenance stops with an error.
func (ReencryptReport) PartialResult() {}

// KeyRotationTransform rewrites factor ciphertext or an OAuth challenge payload.
// A proof transformation reports an inactive-key dependency without rewriting it.
// Implementations must return promptly; stores may retry transformations.
type KeyRotationTransform func(kind, id, value string) (replacement string, changed bool, err error)

// KeyRotationStore optionally supports bounded, transactionally safe key maintenance.
type KeyRotationStore interface {
	// ReencryptKeys applies transformations without overwriting concurrent authentication updates.
	// Implementations must honor context cancellation, bound batches, and report only
	// committed updates. They must not include record contents in returned errors.
	ReencryptKeys(context.Context, KeyRotationTransform, ReencryptOptions) (ReencryptReport, error)
}

// ReencryptKeys migrates retained ciphertext to the configured active encryption key.
// Previous proof hashes cannot be rewritten; retain their keys until challenges expire.
func (s *Service) ReencryptKeys(ctx context.Context, o ReencryptOptions) (ReencryptReport, error) {
	var empty ReencryptReport
	if o.BatchSize == 0 {
		o.BatchSize = 100
	}
	if o.Timeout == 0 {
		o.Timeout = 2 * time.Minute
	}
	if o.BatchSize < 1 || o.BatchSize > 1000 || o.Timeout < 0 {
		return empty, ErrInvalidInput
	}
	o.now = s.now()
	store, ok := s.store.(KeyRotationStore)
	if !ok {
		return empty, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	report, err := store.ReencryptKeys(ctx, func(kind, id, value string) (string, bool, error) {
		switch kind {
		case "proof":
			key, digest, ok := strings.Cut(value, ":")
			if !ok {
				return "", false, ErrUnavailable
			}
			if _, exists := s.keyByID(key, false); !exists {
				return "", false, ErrUnavailable
			}
			decoded, err := base64.RawURLEncoding.Strict().DecodeString(digest)
			if err != nil || len(decoded) != sha256.Size {
				return "", false, ErrUnavailable
			}
			return value, key != s.activeKeyID(false), nil
		case "factor":
			return s.reencryptValue(value, "totp:"+id)
		case "oauth":
			var p oauthPayload
			if json.Unmarshal([]byte(value), &p) != nil {
				return "", false, ErrUnavailable
			}
			changed := false
			for _, field := range []struct {
				value   *string
				purpose string
			}{{&p.Verifier, "oauth-verifier:" + p.Nonce}, {&p.Code, "oauth-code:" + id}} {
				if *field.value == "" {
					continue
				}
				v, c, e := s.reencryptValue(*field.value, field.purpose)
				if e != nil {
					return "", false, e
				}
				*field.value = v
				changed = changed || c
			}
			if !changed {
				return value, false, nil
			}
			b, e := json.Marshal(p)
			return string(b), true, e
		}
		return "", false, ErrInvalidInput
	}, o)
	if err != nil {
		return report, rotationError(ctx)
	}
	return report, nil
}

// reencryptValue authenticates a retained ciphertext and replaces inactive-key envelopes.
func (s *Service) reencryptValue(value, purpose string) (string, bool, error) {
	plain, e := s.decrypt(value, purpose)
	if e != nil {
		return "", false, ErrUnavailable
	}
	id, _, ok := strings.Cut(value, ".")
	if !ok {
		return "", false, ErrUnavailable
	}
	if id == s.activeKeyID(true) {
		return value, false, nil
	}
	sealed, e := s.encrypt(plain, purpose)
	return sealed, e == nil, e
}

// reencryptCommand exposes explicit auth ciphertext maintenance without Boot side effects.
type reencryptCommand struct {
	// service supplies the validated keys and authoritative store.
	service *Service
}

// Name identifies the auth namespace's key-maintenance command.
func (*reencryptCommand) Name() string { return "reencrypt-keys" }

// RequiresBoot prevents administrative maintenance from starting background workers.
func (*reencryptCommand) RequiresBoot() bool { return false }

// Run validates maintenance arguments and returns a safe progress report.
func (c *reencryptCommand) Run(ctx context.Context, a *cmd.App) (any, error) {
	var o ReencryptOptions
	f := flag.NewFlagSet("reencrypt-keys", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.BoolVar(&o.DryRun, "dry-run", false, "report changes without writing")
	f.IntVar(&o.BatchSize, "batch-size", 100, "records per transaction (maximum 1000)")
	f.DurationVar(&o.Timeout, "timeout", 2*time.Minute, "overall operation timeout")
	if e := f.Parse(a.Args()); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return "reencrypt-keys [--dry-run] [--batch-size 100] [--timeout 2m]", nil
		}
		return nil, ErrInvalidInput
	}
	if len(f.Args()) != 0 {
		return nil, ErrInvalidInput
	}
	return c.service.ReencryptKeys(ctx, o)
}

// Verify maintenance opts out of application Boot through the optional command capability.
var _ cmd.BootPolicy = (*reencryptCommand)(nil)
