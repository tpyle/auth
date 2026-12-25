package authsqlite

import (
	"context"
	"database/sql"
	"time"

	"github.com/tpyle/auth/v2"
)

// Interface checks.
var (
	_ auth.UserStore           = (*Store)(nil)
	_ auth.PasswordHashUpdater = (*Store)(nil)
	_ auth.KeyStore            = (*Store)(nil)
	_ auth.RefreshTokenStore   = (*Store)(nil)
	_ auth.RefreshTokenPurger  = (*Store)(nil)
)

// defaultPurgeBatchSize is how many rows each statement of
// PurgeExpiredRefreshTokens deletes.
const defaultPurgeBatchSize = 1000

// Store implements every auth store interface on one SQLite database. It is
// safe for concurrent use.
type Store struct {
	db             *sql.DB
	purgeBatchSize int
}

// New returns a Store that uses db for every operation. The caller remains
// responsible for closing db, after closing every Authorizer that uses it.
func New(db *sql.DB) *Store {
	return &Store{db: db, purgeBatchSize: defaultPurgeBatchSize}
}

// Options returns the auth options that make an Authorizer use s as its
// user, key and refresh-token store. Append further options to the result:
//
//	auth.New(ctx, append(store.Options(), auth.WithIssuer("me"))...)
func (s *Store) Options() []auth.Option {
	return []auth.Option{
		auth.WithUserStore(s),
		auth.WithKeyStore(s),
		auth.WithRefreshTokenStore(s),
	}
}

// inTx runs fn in a transaction, committing if it returns nil.
//
// The first statement of fn must be a write, even if it might change no
// rows. It takes SQLite's write lock, waiting for it if necessary, so
// everything fn then reads stays current until commit. A transaction that
// reads first can instead fail with SQLITE_BUSY at its first write, without
// waiting, if another connection has written in between.
func (s *Store) inTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// Times are stored as integers because drivers disagree on how to store a
// time.Time, and some of their text formats do not sort in time order.

// nullMicros encodes t, mapping the zero time to NULL.
func nullMicros(t time.Time) sql.NullInt64 {
	return sql.NullInt64{Int64: t.UnixMicro(), Valid: !t.IsZero()}
}

// fromNullMicros reverses nullMicros.
func fromNullMicros(n sql.NullInt64) time.Time {
	if !n.Valid {
		return time.Time{}
	}
	return fromMicros(n.Int64)
}

// fromMicros reverses time.Time.UnixMicro.
func fromMicros(n int64) time.Time { return time.UnixMicro(n).UTC() }
