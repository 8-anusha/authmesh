package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRevokeUserInvalidatesOnlyThatUser(t *testing.T) {
	ctx := context.Background()
	s := NewStore(time.Hour)
	a1, _ := s.Create(ctx, Session{User: User{Subject: "A"}})
	a2, _ := s.Create(ctx, Session{User: User{Subject: "A"}})
	b, _ := s.Create(ctx, Session{User: User{Subject: "B"}})

	n, err := s.RevokeUser(ctx, "A")
	if err != nil || n != 2 {
		t.Fatalf("revoked %d sessions (err %v), want 2", n, err)
	}
	for _, id := range []string{a1, a2} {
		if _, ok, _ := s.Get(ctx, id); ok {
			t.Fatal("revoked session still valid")
		}
	}
	if _, ok, _ := s.Get(ctx, b); !ok {
		t.Fatal("unrelated user's session was revoked")
	}
}

func TestRequireAuthRejectsRevokedSession(t *testing.T) {
	ctx := context.Background()
	store := NewStore(time.Hour)
	h := &Handler{sessions: store}
	id, _ := store.Create(ctx, Session{User: User{Subject: "u1", Username: "alice", Active: true}})

	called := 0
	protected := h.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called++ }))
	do := func() int {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: id})
		rec := httptest.NewRecorder()
		protected.ServeHTTP(rec, r)
		return rec.Code
	}

	if code := do(); code != http.StatusOK || called != 1 {
		t.Fatalf("before revoke: code %d, called %d", code, called)
	}
	_, _ = store.RevokeUser(ctx, "u1")
	if code := do(); code != http.StatusUnauthorized || called != 1 {
		t.Fatalf("after revoke: code %d (want 401), called %d (want 1)", code, called)
	}
}

type brokenStore struct{}

func (brokenStore) Create(context.Context, Session) (string, error) { return "", errors.New("db down") }
func (brokenStore) Get(context.Context, string) (Session, bool, error) {
	return Session{}, false, errors.New("db down")
}
func (brokenStore) Delete(context.Context, string) error { return errors.New("db down") }
func (brokenStore) RevokeUser(context.Context, string) (int, error) {
	return 0, errors.New("db down")
}

func TestRequireAuthFailsClosedWhenSessionStoreIsDown(t *testing.T) {
	h := &Handler{sessions: brokenStore{}}
	protected := h.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("handler ran although sessions could not be verified")
	}))
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: "anything"})
	rec := httptest.NewRecorder()
	protected.ServeHTTP(rec, r)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
}

func TestSessionExpires(t *testing.T) {
	ctx := context.Background()
	s := NewStore(time.Millisecond)
	id, _ := s.Create(ctx, Session{User: User{Subject: "A"}})
	time.Sleep(10 * time.Millisecond)
	if _, ok, _ := s.Get(ctx, id); ok {
		t.Fatal("expired session still valid")
	}
}
