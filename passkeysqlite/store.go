package passkeysqlite

import (
	"context"
	"database/sql"
	"sync"
	"time"

	"github.com/tpyle/auth/passkey"
)

// Interface checks.
var (
	_ passkey.UserStore       = (*Store)(nil)
	_ passkey.CredentialStore = (*Store)(nil)
	_ passkey.CeremonyStore   = (*Store)(nil)
)

const (
	// defaultCeremonyPurgeInterval is the least time between the purges
	// SaveCeremony runs.
	defaultCeremonyPurgeInterval = time.Minute
	// defaultPurgeBatchSize is how many ceremonies each purge statement
	// deletes.
	defaultPurgeBatchSize = 1000
	// ceremonyPurgeTimeout bounds how long SaveCeremony's purge can delay
	// the request it runs in.
	ceremonyPurgeTimeout = 5 * time.Second
)

// Store implements the passkey store interfaces on one SQLite database. It
// is safe for concurrent use.
type Store struct {
	db             *sql.DB
	now            func() time.Time
	purgeInterval  time.Duration
	purgeBatchSize int

	mu        sync.Mutex
	lastPurge time.Time // when SaveCeremony last purged
}

// Option configures a [Store].
type Option func(*Store)

// WithCeremonyPurgeInterval sets the least time between the purges of
// expired ceremonies that [Store.SaveCeremony] runs. The default is one
// minute. Zero or a negative value disables them; then call
// [Store.PurgeExpiredCeremonies] yourself.
func WithCeremonyPurgeInterval(d time.Duration) Option {
	return func(s *Store) { s.purgeInterval = d }
}

// WithClock overrides the time source used to decide which ceremonies
// [Store.SaveCeremony] purges, and to date new users. Defaults to
// [time.Now]. Pass the same clock given to passkey.WithClock, so ceremonies
// are not purged before the passkey service considers them expired.
func WithClock(now func() time.Time) Option {
	return func(s *Store) { s.now = now }
}

// New returns a Store that uses db for every operation. The caller remains
// responsible for closing db.
func New(db *sql.DB, opts ...Option) *Store {
	s := &Store{
		db:             db,
		now:            time.Now,
		purgeInterval:  defaultCeremonyPurgeInterval,
		purgeBatchSize: defaultPurgeBatchSize,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// Options returns the passkey options that make a passkey service use s as
// its user, credential and ceremony store. Append the other options, such as
// passkey.WithRelyingParty and passkey.WithTokenIssuer, to the result.
func (s *Store) Options() []passkey.Option {
	return []passkey.Option{
		passkey.WithUserStore(s),
		passkey.WithCredentialStore(s),
		passkey.WithCeremonyStore(s),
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

// fromMicros reverses time.Time.UnixMicro.
func fromMicros(n int64) time.Time { return time.UnixMicro(n).UTC() }
