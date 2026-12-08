package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRevokeUserInvalidatesOnlyThatUser(t *testing.T) {
	s := NewStore(time.Hour)
	a1 := s.Create(Session{User: User{Subject: "A"}})
	a2 := s.Create(Session{User: User{Subject: "A"}})
	b := s.Create(Session{User: User{Subject: "B"}})

	if n := s.RevokeUser("A"); n != 2 {
		t.Fatalf("revoked %d sessions, want 2", n)
	}
	for _, id := range []string{a1, a2} {
		if _, ok := s.Get(id); ok {
			t.Fatal("revoked session still valid")
		}
	}
	if _, ok := s.Get(b); !ok {
		t.Fatal("unrelated user's session was revoked")
	}
}

func TestRequireAuthRejectsRevokedSession(t *testing.T) {
	store := NewStore(time.Hour)
	h := &Handler{sessions: store}
	id := store.Create(Session{User: User{Subject: "u1", Username: "alice", Active: true}})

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
	store.RevokeUser("u1")
	if code := do(); code != http.StatusUnauthorized || called != 1 {
		t.Fatalf("after revoke: code %d (want 401), called %d (want 1)", code, called)
	}
}

func TestSessionExpires(t *testing.T) {
	s := NewStore(time.Millisecond)
	id := s.Create(Session{User: User{Subject: "A"}})
	time.Sleep(10 * time.Millisecond)
	if _, ok := s.Get(id); ok {
		t.Fatal("expired session still valid")
	}
}
