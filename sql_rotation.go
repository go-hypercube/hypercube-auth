package auth

import (
	"context"
	"fmt"
	"time"

	"github.com/go-hypercube/go-hypercube/database"
	"github.com/go-hypercube/go-hypercube/database/sqltime"
)

// rotationRow buffers one locked record while keeping database cursors closed during updates.
type rotationRow struct {
	// numericID is the generated local storage identity.
	numericID int64
	// publicID supplies authenticated encryption binding.
	publicID string
	// value is retained ciphertext or OAuth JSON, never diagnostic data.
	value string
	// proof identifies a challenge proof hash for dependency reporting.
	proof string
	// purpose identifies an OAuth challenge.
	purpose string
}

// ReencryptKeys implements optional explicit SQL key maintenance in bounded transactions.
func (s *SQLStore) ReencryptKeys(ctx context.Context, transform KeyRotationTransform, o ReencryptOptions) (ReencryptReport, error) {
	var report ReencryptReport
	if o.now.IsZero() {
		o.now = time.Now()
	}
	if transform == nil || o.BatchSize < 1 || o.BatchSize > 1000 {
		return report, ErrInvalidInput
	}
	for _, table := range []string{"factors", "challenges"} {
		var upper int64
		if e := s.DB.QueryRowContext(ctx, "SELECT COALESCE(MAX(id),0) FROM auth_"+table).Scan(&upper); e != nil {
			return report, rotationError(ctx)
		}
		var cursor int64
		for cursor < upper {
			var batch ReencryptReport
			var next int64
			e := s.Transact(ctx, func(repo Repository) error {
				batch = ReencryptReport{}
				next = cursor
				r := repo.(*sqlRepository)
				query := "SELECT f.id,u.public_id,f.secret FROM auth_factors f JOIN auth_users u ON u.id=f.user_id WHERE f.id>? AND f.id<=? ORDER BY f.id LIMIT ?"
				if table == "challenges" {
					query = "SELECT id,public_id,payload,secret_hash,purpose FROM auth_challenges WHERE id>? AND id<=? AND expires_at>? ORDER BY id LIMIT ?"
				}
				if s.Dialect != database.SQLite {
					query += " FOR UPDATE"
				}
				args := []any{cursor, upper, o.BatchSize}
				if table == "challenges" {
					args = []any{cursor, upper, sqltime.Value(s.Dialect, o.now), o.BatchSize}
				}
				rows, e := r.tx.QueryContext(ctx, s.Dialect.Bind(query), args...)
				if e != nil {
					return e
				}
				entries := make([]rotationRow, 0, o.BatchSize)
				for rows.Next() {
					var row rotationRow
					if table == "factors" {
						e = rows.Scan(&row.numericID, &row.publicID, &row.value)
					} else {
						e = rows.Scan(&row.numericID, &row.publicID, &row.value, &row.proof, &row.purpose)
					}
					if e != nil {
						_ = rows.Close()
						return e
					}
					entries = append(entries, row)
				}
				e = rows.Err()
				closeErr := rows.Close()
				if e != nil {
					return e
				}
				if closeErr != nil {
					return closeErr
				}
				for _, row := range entries {
					next = row.numericID
					batch.Scanned++
					if row.proof != "" {
						_, old, e := transform("proof", row.publicID, row.proof)
						if e != nil {
							return e
						}
						if old {
							batch.PreviousProofs++
						}
					}
					kind := "factor"
					column := "secret"
					if table == "challenges" {
						if row.purpose != "oauth" {
							continue
						}
						kind = "oauth"
						column = "payload"
					}
					replacement, changed, e := transform(kind, row.publicID, row.value)
					if e != nil {
						return e
					}
					if !changed {
						continue
					}
					if o.DryRun {
						batch.WouldUpdate++
						continue
					}
					predicate := column + "=?"
					if table == "challenges" && s.Dialect == database.MySQL {
						predicate = column + "=CAST(? AS JSON)"
					}
					result, e := r.tx.ExecContext(ctx, s.Dialect.Bind("UPDATE auth_"+table+" SET "+column+"=? WHERE id=? AND "+predicate), replacement, row.numericID, row.value)
					if e != nil {
						return e
					}
					updated, e := result.RowsAffected()
					if e != nil {
						return e
					}
					if updated != 1 {
						return ErrUnavailable
					}
					batch.Updated += updated
				}
				if len(entries) < o.BatchSize {
					next = upper
				}
				return nil
			})
			if e != nil {
				return report, rotationError(ctx)
			}
			report.Scanned += batch.Scanned
			report.Updated += batch.Updated
			report.WouldUpdate += batch.WouldUpdate
			report.PreviousProofs += batch.PreviousProofs
			cursor = next
		}
	}
	return report, nil
}

// rotationError preserves cancellation while redacting database and collaborator errors.
func rotationError(ctx context.Context) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	return fmt.Errorf("auth key maintenance failed: %w", ErrUnavailable)
}

// Verify SQL store supports optional maintenance without changing the Store contract.
var _ KeyRotationStore = (*SQLStore)(nil)
