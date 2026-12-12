package audit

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
//	AUTHMESH_TEST_DSN=postgres://authmesh:authmesh@localhost:5432/authmesh go test ./internal/audit -count=1 -v
//
// Uses a throwaway schema, so it never touches real audit data.
func TestStoreIntegration(t *testing.T) {
	dsn := os.Getenv("AUTHMESH_TEST_DSN")
	if dsn == "" {
		t.Skip("AUTHMESH_TEST_DSN not set")
	}
	ctx := context.Background()

	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	schema := fmt.Sprintf("test_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")

	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	s, err := NewStore(ctx, dsn+sep+"search_path="+schema)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	must := func(e Event) {
		if err := s.Record(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	must(Event{Type: "authz.decision", ActorUsername: "alice", Action: "read", ResourceType: "environment", Resource: "production", Outcome: "deny",
		Detail: map[string]any{"roles": []string{"developer"}}})
	must(Event{Type: "user.deactivate", ActorUsername: "bob", Action: "deactivate", ResourceType: "user", Resource: "u1", Outcome: "success"})

	all, err := s.List(ctx, Filter{})
	if err != nil || len(all) != 2 {
		t.Fatalf("list: %v, %d records", err, len(all))
	}
	if all[0].Type != "user.deactivate" {
		t.Fatalf("expected newest first, got %s", all[0].Type)
	}

	denies, _ := s.List(ctx, Filter{Outcome: "deny"})
	if len(denies) != 1 || denies[0].ActorUsername != "alice" {
		t.Fatalf("outcome filter wrong: %+v", denies)
	}
	if roles, ok := denies[0].Detail["roles"].([]any); !ok || len(roles) != 1 {
		t.Fatalf("detail not round-tripped: %+v", denies[0].Detail)
	}

	// Append-only: UPDATE and DELETE must be rejected by the trigger.
	if _, err := s.pool.Exec(ctx, "UPDATE audit_events SET outcome = 'allow'"); err == nil {
		t.Fatal("UPDATE succeeded; audit log is not append-only")
	}
	if _, err := s.pool.Exec(ctx, "DELETE FROM audit_events"); err == nil {
		t.Fatal("DELETE succeeded; audit log is not append-only")
	}
}
