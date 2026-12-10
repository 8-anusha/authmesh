package authz

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/your-username/authmesh/internal/audit"
	"github.com/your-username/authmesh/internal/auth"
)

type fakeRecorder struct {
	events []audit.Event
	err    error
}

func (f *fakeRecorder) Record(_ context.Context, e audit.Event) error {
	f.events = append(f.events, e)
	return f.err
}

func run(c *Client, status *int) {
	h := c.Require("read", func(*http.Request) Resource { return Resource{Environment: "production"} })(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
	)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(auth.WithUser(req.Context(), auth.User{
		Subject: "u1", Username: "alice", Roles: []string{"developer"}, Groups: []string{"engineering"}, Active: true,
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	*status = rec.Code
}

func TestDecisionsAreAudited(t *testing.T) {
	for _, tc := range []struct {
		body        string
		wantStatus  int
		wantOutcome string
	}{
		{`{"result":true}`, 200, "allow"},
		{`{"result":false}`, 403, "deny"},
	} {
		srv := fakeOPA(t, 200, tc.body)
		rec := &fakeRecorder{}
		c := NewClient(srv.URL)
		c.Audit = rec
		var status int
		run(c, &status)
		srv.Close()

		if status != tc.wantStatus {
			t.Errorf("status = %d, want %d", status, tc.wantStatus)
		}
		if len(rec.events) != 1 {
			t.Fatalf("got %d audit events, want 1", len(rec.events))
		}
		e := rec.events[0]
		if e.Type != "authz.decision" || e.Outcome != tc.wantOutcome || e.ActorUsername != "alice" ||
			e.Action != "read" || e.ResourceType != "environment" || e.Resource != "production" {
			t.Errorf("unexpected event: %+v", e)
		}
	}
}

func TestOPAFailureIsAuditedAsError(t *testing.T) {
	srv := fakeOPA(t, 200, `{"result":true}`)
	url := srv.URL
	srv.Close() // OPA down

	rec := &fakeRecorder{}
	c := NewClient(url)
	c.Audit = rec
	var status int
	run(c, &status)

	if status != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", status)
	}
	if len(rec.events) != 1 || rec.events[0].Outcome != "error" {
		t.Fatalf("expected one error event, got %+v", rec.events)
	}
}

func TestAuditFailureDoesNotBlockRequest(t *testing.T) {
	srv := fakeOPA(t, 200, `{"result":true}`)
	defer srv.Close()
	rec := &fakeRecorder{err: errors.New("db down")}
	c := NewClient(srv.URL)
	c.Audit = rec
	var status int
	run(c, &status)

	if status != http.StatusOK {
		t.Fatalf("status = %d: audit outage must not take down authorized requests", status)
	}
	if len(rec.events) != 1 {
		t.Fatal("audit write was not attempted")
	}
}
