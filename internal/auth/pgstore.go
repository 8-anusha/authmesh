package auth

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/your-username/authmesh/internal/pgmigrate"
)

//go:embed migrations/*.sql
var sessionMigrations embed.FS

// PGStore keeps sessions in Postgres so every replica sees the same sessions:
// a login handled by one pod works on all of them, sessions survive restarts and
// rolling updates, and revoking a user's sessions takes effect everywhere at once.
type PGStore struct {
	pool *pgxpool.Pool
	ttl  time.Duration
}

func NewPGStore(ctx context.Context, dsn string, ttl time.Duration) (*PGStore, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("connect session db: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping session db: %w", err)
	}
	if err := pgmigrate.Apply(ctx, pool, sessionMigrations, "migrations", "schema_migrations_sessions"); err != nil {
		pool.Close()
		return nil, fmt.Errorf("migrate session db: %w", err)
	}
	return &PGStore{pool: pool, ttl: ttl}, nil
}

func (s *PGStore) Close()                         { s.pool.Close() }
func (s *PGStore) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

func hashID(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

func (s *PGStore) Create(ctx context.Context, sess Session) (string, error) {
	id := RandomString(32)
	data, err := json.Marshal(sess)
	if err != nil {
		return "", err
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO sessions (id_hash, sub, data, expires_at)
		VALUES ($1, $2, $3::text::jsonb, now() + make_interval(secs => $4))`,
		hashID(id), sess.User.Subject, string(data), s.ttl.Seconds())
	if err != nil {
		return "", fmt.Errorf("create session: %w", err)
	}
	return id, nil
}

func (s *PGStore) Get(ctx context.Context, id string) (Session, bool, error) {
	var data string
	err := s.pool.QueryRow(ctx,
		`SELECT data::text FROM sessions WHERE id_hash = $1 AND expires_at > now()`, hashID(id)).Scan(&data)
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, false, nil
	}
	if err != nil {
		return Session{}, false, fmt.Errorf("get session: %w", err)
	}
	var sess Session
	if err := json.Unmarshal([]byte(data), &sess); err != nil {
		return Session{}, false, fmt.Errorf("decode session: %w", err)
	}
	return sess, true, nil
}

func (s *PGStore) Delete(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE id_hash = $1`, hashID(id))
	return err
}

func (s *PGStore) RevokeUser(ctx context.Context, sub string) (int, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE sub = $1`, sub)
	if err != nil {
		return 0, fmt.Errorf("revoke sessions: %w", err)
	}
	return int(tag.RowsAffected()), nil
}

// DeleteExpired removes expired rows. Expired sessions are already invisible to
// Get; this just keeps the table small.
func (s *PGStore) DeleteExpired(ctx context.Context) (int, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE expires_at <= now()`)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// RunJanitor periodically deletes expired sessions until ctx is cancelled.
func (s *PGStore) RunJanitor(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			n, err := s.DeleteExpired(cctx)
			cancel()
			if err != nil {
				slog.Warn("session cleanup failed", "err", err)
			} else if n > 0 {
				slog.Info("expired sessions removed", "count", n)
			}
		}
	}
}
