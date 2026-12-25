package authsqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/tpyle/auth/v2"
)

// CreateRefreshToken implements [auth.RefreshTokenStore]. The transaction
// holds the write lock from its first statement, so a concurrent revocation
// happens either before it, and is seen by the check for a revoked family, or
// after it, and deletes the new token.
func (s *Store) CreateRefreshToken(ctx context.Context, rec auth.RefreshTokenRecord) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		var err error
		if rec.ParentID == uuid.Nil {
			// A login.
			_, err = tx.ExecContext(ctx,
				`INSERT INTO auth_refresh_families (id, subject, expires_at) VALUES (?, ?, ?)`,
				rec.FamilyID.String(), rec.Subject, rec.ExpiresAt.UnixMicro())
		} else {
			err = continueFamily(ctx, tx, rec)
		}
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx,
			`INSERT INTO auth_refresh_tokens (id, parent_id, family_id, subject, issued_at, expires_at)
			VALUES (?, ?, ?, ?, ?, ?)`,
			rec.ID.String(), rec.ParentID.String(), rec.FamilyID.String(), rec.Subject,
			rec.IssuedAt.UnixMicro(), rec.ExpiresAt.UnixMicro())
		return err
	})
}

// continueFamily extends the family of rec to cover its expiry, and checks
// that rec may join it. The extension comes first to take the write lock; it
// is rolled back if the check fails.
func continueFamily(ctx context.Context, tx *sql.Tx, rec auth.RefreshTokenRecord) error {
	if _, err := tx.ExecContext(ctx,
		`UPDATE auth_refresh_families SET expires_at = max(expires_at, ?) WHERE id = ?`,
		rec.ExpiresAt.UnixMicro(), rec.FamilyID.String()); err != nil {
		return err
	}
	var (
		subject string
		revoked bool
	)
	err := tx.QueryRowContext(ctx,
		`SELECT subject, revoked FROM auth_refresh_families WHERE id = ?`, rec.FamilyID.String(),
	).Scan(&subject, &revoked)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("%w: family %s no longer exists", auth.ErrTokenRevoked, rec.FamilyID)
	case err != nil:
		return err
	case revoked:
		return fmt.Errorf("%w: family %s", auth.ErrTokenRevoked, rec.FamilyID)
	case subject != rec.Subject:
		// RevokeRefreshTokensForSubject finds tokens by their own subject and
		// families by theirs, so the two must agree.
		return fmt.Errorf("authsqlite: token for %q cannot join family %s of %q", rec.Subject, rec.FamilyID, subject)
	}
	return nil
}

// ConsumeRefreshToken implements [auth.RefreshTokenStore].
func (s *Store) ConsumeRefreshToken(ctx context.Context, id uuid.UUID, now time.Time) (auth.RefreshTokenRecord, error) {
	var rec auth.RefreshTokenRecord
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		// Of any number of concurrent callers, only one changes the row.
		res, err := tx.ExecContext(ctx,
			`UPDATE auth_refresh_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL`,
			now.UnixMicro(), id.String())
		if err != nil {
			return err
		}
		claimed, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if rec, err = findRefreshToken(ctx, tx, id); err != nil {
			return err
		}
		if claimed > 0 {
			rec.UsedAt = time.Time{} // the record as it was before this call
		}
		return nil
	})
	if err != nil {
		return auth.RefreshTokenRecord{}, err
	}
	return rec, nil
}

// findRefreshToken loads a token by ID. A missing token is reported as an
// error wrapping [auth.ErrRefreshTokenNotFound].
func findRefreshToken(ctx context.Context, tx *sql.Tx, id uuid.UUID) (auth.RefreshTokenRecord, error) {
	rec := auth.RefreshTokenRecord{ID: id}
	var (
		parentID, familyID  string
		issuedAt, expiresAt int64
		usedAt              sql.NullInt64
	)
	err := tx.QueryRowContext(ctx,
		`SELECT parent_id, family_id, subject, issued_at, expires_at, used_at
		FROM auth_refresh_tokens WHERE id = ?`, id.String(),
	).Scan(&parentID, &familyID, &rec.Subject, &issuedAt, &expiresAt, &usedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return rec, fmt.Errorf("%w: %s", auth.ErrRefreshTokenNotFound, id)
	}
	if err != nil {
		return rec, err
	}
	if rec.ParentID, err = uuid.Parse(parentID); err != nil {
		return rec, fmt.Errorf("authsqlite: refresh token %s parent %q: %w", id, parentID, err)
	}
	if rec.FamilyID, err = uuid.Parse(familyID); err != nil {
		return rec, fmt.Errorf("authsqlite: refresh token %s family %q: %w", id, familyID, err)
	}
	rec.IssuedAt = fromMicros(issuedAt)
	rec.ExpiresAt = fromMicros(expiresAt)
	rec.UsedAt = fromNullMicros(usedAt)
	return rec, nil
}

// RevokeRefreshTokenFamily implements [auth.RefreshTokenStore].
func (s *Store) RevokeRefreshTokenFamily(ctx context.Context, familyID uuid.UUID) error {
	return s.revoke(ctx,
		`UPDATE auth_refresh_families SET revoked = 1 WHERE id = ?`,
		`DELETE FROM auth_refresh_tokens WHERE family_id = ?`,
		familyID.String())
}

// RevokeRefreshTokensForSubject implements [auth.RefreshTokenStore].
func (s *Store) RevokeRefreshTokensForSubject(ctx context.Context, subject string) error {
	return s.revoke(ctx,
		`UPDATE auth_refresh_families SET revoked = 1 WHERE subject = ?`,
		`DELETE FROM auth_refresh_tokens WHERE subject = ?`,
		subject)
}

// revoke marks families revoked and deletes their tokens in one transaction.
func (s *Store) revoke(ctx context.Context, markFamilies, deleteTokens, arg string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, markFamilies, arg); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, deleteTokens, arg)
		return err
	})
}

// PurgeExpiredRefreshTokens deletes refresh tokens and families that expired
// before now, and returns how many rows were deleted. It implements
// [auth.RefreshTokenPurger], so every Authorizer using the store calls it in
// the background (see auth.Config.RefreshPurgeInterval); call it directly
// only to purge on a schedule of your own.
//
// Rows are deleted in batches of 1000, so that clearing a large backlog does
// not keep other writers waiting for long.
func (s *Store) PurgeExpiredRefreshTokens(ctx context.Context, now time.Time) (int64, error) {
	var total int64
	// The ORDER BY makes the choice of rows deterministic, which databases
	// that replicate statements, such as github.com/tpyle/msql, rely on.
	for _, stmt := range []string{
		// A family expires no earlier than its last token, so deleting tokens
		// first never leaves a token without its family.
		`DELETE FROM auth_refresh_tokens WHERE id IN (
			SELECT id FROM auth_refresh_tokens WHERE expires_at < ? ORDER BY expires_at, id LIMIT ?)`,
		`DELETE FROM auth_refresh_families WHERE id IN (
			SELECT id FROM auth_refresh_families WHERE expires_at < ? ORDER BY expires_at, id LIMIT ?)`,
	} {
		for {
			res, err := s.db.ExecContext(ctx, stmt, now.UnixMicro(), s.purgeBatchSize)
			if err != nil {
				return total, err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return total, err
			}
			total += n
			if n < int64(s.purgeBatchSize) {
				break
			}
		}
	}
	return total, nil
}
