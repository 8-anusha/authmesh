package audit

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/your-username/authmesh/internal/pgmigrate"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

type Store struct {
	pool *pgxpool.Pool
}

// NewStore connects, then applies any pending migrations.
func NewStore(ctx context.Context, dsn string) (*Store, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("connect audit db: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping audit db: %w", err)
	}
	if err := pgmigrate.Apply(ctx, pool, migrationsFS, "migrations", "schema_migrations"); err != nil {
		pool.Close()
		return nil, fmt.Errorf("migrate audit db: %w", err)
	}
	return &Store{pool: pool}, nil
}

func (s *Store) Close() { s.pool.Close() }

func (s *Store) Record(ctx context.Context, e Event) error {
	detail := e.Detail
	if detail == nil {
		detail = map[string]any{}
	}
	b, err := json.Marshal(detail)
	if err != nil {
		return fmt.Errorf("marshal audit detail: %w", err)
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO audit_events
			(event_type, actor_sub, actor_username, action, resource_type, resource, outcome, detail)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8::text::jsonb)`,
		e.Type, e.ActorSub, e.ActorUsername, e.Action, e.ResourceType, e.Resource, e.Outcome, string(b))
	return err
}

type Filter struct {
	Limit   int    // default 100, max 500
	Type    string // exact match on event type
	Actor   string // exact match on username
	Outcome string // exact match
}

// List returns events newest first.
func (s *Store) List(ctx context.Context, f Filter) ([]Record, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	var where []string
	var args []any
	add := func(col, val string) { // col is always a constant below, never user input
		if val != "" {
			args = append(args, val)
			where = append(where, fmt.Sprintf("%s = $%d", col, len(args)))
		}
	}
	add("event_type", f.Type)
	add("actor_username", f.Actor)
	add("outcome", f.Outcome)

	q := `SELECT id, at, event_type, actor_sub, actor_username, action, resource_type, resource, outcome, detail::text
	      FROM audit_events`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	args = append(args, f.Limit)
	q += fmt.Sprintf(" ORDER BY id DESC LIMIT $%d", len(args))

	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Record
	for rows.Next() {
		var r Record
		var detail string
		if err := rows.Scan(&r.ID, &r.At, &r.Type, &r.ActorSub, &r.ActorUsername, &r.Action,
			&r.ResourceType, &r.Resource, &r.Outcome, &detail); err != nil {
			return nil, err
		}
		if detail != "" && detail != "{}" {
			_ = json.Unmarshal([]byte(detail), &r.Detail)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
