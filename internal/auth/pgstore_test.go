package auth

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Run with:
//
//	AUTHMESH_TEST_DSN=postgres://authmesh:authmesh@localhost:5432/authmesh go test ./internal/auth -count=1 -v
//
// Each test uses a throwaway schema, so real sessions are never touched.
func testDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("AUTHMESH_TEST_DSN")
	if dsn == "" {
		t.Skip("AUTHMESH_TEST_DSN not set")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("test_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
		admin.Close(ctx)
	})
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	return dsn + sep + "search_path=" + schema
}

func newPG(t *testing.T, dsn string) *PGStore {
	t.Helper()
	s, err := NewPGStore(context.Background(), dsn, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

// The point of this phase: two "replicas" (two stores on the same database)
// share sessions, and revoking on one takes effect on the other immediately.
func TestPGStoreIsSharedAcrossReplicas(t *testing.T) {
	ctx := context.Background()
	dsn := testDSN(t)
	a, b := newPG(t, dsn), newPG(t, dsn)

	id, err := a.Create(ctx, Session{IDToken: "tok", User: User{Subject: "u1", Username: "alice", Roles: []string{"developer"}, Active: true}})
	if err != nil {
		t.Fatal(err)
	}
	got, ok, err := b.Get(ctx, id)
	if err != nil || !ok {
		t.Fatalf("replica B can't see replica A's session: ok=%v err=%v", ok, err)
	}
	if got.User.Username != "alice" || len(got.User.Roles) != 1 || got.IDToken != "tok" {
		t.Fatalf("session did not round-trip: %+v", got)
	}

	n, err := a.RevokeUser(ctx, "u1")
	if err != nil || n != 1 {
		t.Fatalf("revoke: n=%d err=%v", n, err)
	}
	if _, ok, _ := b.Get(ctx, id); ok {
		t.Fatal("session revoked on A is still valid on B")
	}
}

func TestPGStoreRevokeOnlyAffectsThatUser(t *testing.T) {
	ctx := context.Background()
	s := newPG(t, testDSN(t))
	_, _ = s.Create(ctx, Session{User: User{Subject: "A"}})
	_, _ = s.Create(ctx, Session{User: User{Subject: "A"}})
	other, _ := s.Create(ctx, Session{User: User{Subject: "B"}})

	if n, _ := s.RevokeUser(ctx, "A"); n != 2 {
		t.Fatalf("revoked %d, want 2", n)
	}
	if _, ok, _ := s.Get(ctx, other); !ok {
		t.Fatal("other user's session was revoked")
	}
}

func TestPGStoreKeepsOnlyAHashOfTheSessionID(t *testing.T) {
	ctx := context.Background()
	s := newPG(t, testDSN(t))
	id, _ := s.Create(ctx, Session{User: User{Subject: "A"}})

	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM sessions WHERE id_hash = $1`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatal("raw cookie value is stored in the database")
	}
}

func TestPGStoreExpiry(t *testing.T) {
	ctx := context.Background()
	s := newPG(t, testDSN(t))
	id, _ := s.Create(ctx, Session{User: User{Subject: "A"}})

	if _, err := s.pool.Exec(ctx, `UPDATE sessions SET expires_at = now() - interval '1 minute'`); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Get(ctx, id); ok {
		t.Fatal("expired session still valid")
	}
	if n, err := s.DeleteExpired(ctx); err != nil || n != 1 {
		t.Fatalf("DeleteExpired: n=%d err=%v", n, err)
	}
}
