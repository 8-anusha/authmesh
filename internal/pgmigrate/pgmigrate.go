// Package pgmigrate applies embedded SQL migrations to Postgres.
package pgmigrate

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

var tableName = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)

// Apply runs every *.sql file in dir (in name order) that is not yet recorded in
// `table`. Everything happens in one transaction guarded by an advisory lock, so
// replicas starting at the same time queue up instead of racing, and a failed
// migration leaves no partial state.
func Apply(ctx context.Context, pool *pgxpool.Pool, fsys fs.FS, dir, table string) error {
	if !tableName.MatchString(table) {
		return fmt.Errorf("invalid migrations table name %q", table)
	}
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return err
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) // no-op after a successful Commit

	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(727274)"); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, fmt.Sprintf(
		`CREATE TABLE IF NOT EXISTS %s (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`, table)); err != nil {
		return err
	}

	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".sql") {
			continue
		}
		var done bool
		if err := tx.QueryRow(ctx, fmt.Sprintf("SELECT EXISTS (SELECT 1 FROM %s WHERE version = $1)", table), name).Scan(&done); err != nil {
			return err
		}
		if done {
			continue
		}
		sqlText, err := fs.ReadFile(fsys, path.Join(dir, name))
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, string(sqlText)); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if _, err := tx.Exec(ctx, fmt.Sprintf("INSERT INTO %s (version) VALUES ($1)", table), name); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
