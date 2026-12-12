package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"
)

// User is the identity extracted from a verified ID token.
type User struct {
	Subject  string   `json:"sub"`
	Username string   `json:"username"`
	Email    string   `json:"email"`
	Roles    []string `json:"roles"`
	Groups   []string `json:"groups"`
	// Active is true for any live session: deactivation deletes the user's
	// sessions, so a session that exists belongs to an active user.
	Active bool `json:"active"`
}

type Session struct {
	User    User      `json:"user"`
	IDToken string    `json:"id_token"`
	Expires time.Time `json:"expires"`
}

// SessionStore persists sessions. Errors mean "could not answer", which callers
// must treat as a denial (never as "logged in").
type SessionStore interface {
	Create(ctx context.Context, sess Session) (string, error)
	Get(ctx context.Context, id string) (Session, bool, error)
	Delete(ctx context.Context, id string) error
	// RevokeUser deletes every session of a user and returns how many existed.
	RevokeUser(ctx context.Context, sub string) (int, error)
}

var (
	_ SessionStore = (*Store)(nil)
	_ SessionStore = (*PGStore)(nil)
)

// Store is an in-memory SessionStore. Single process only: use it for tests and
// quick local experiments, and PGStore anywhere more than one replica runs.
type Store struct {
	mu   sync.Mutex
	data map[string]Session
	ttl  time.Duration
}

func NewStore(ttl time.Duration) *Store {
	return &Store{data: make(map[string]Session), ttl: ttl}
}

func (s *Store) Create(_ context.Context, sess Session) (string, error) {
	id := RandomString(32)
	sess.Expires = time.Now().Add(s.ttl)
	s.mu.Lock()
	s.data[id] = sess
	s.mu.Unlock()
	return id, nil
}

func (s *Store) Get(_ context.Context, id string) (Session, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.data[id]
	if !ok {
		return Session{}, false, nil
	}
	if time.Now().After(sess.Expires) {
		delete(s.data, id)
		return Session{}, false, nil
	}
	return sess, true, nil
}

func (s *Store) Delete(_ context.Context, id string) error {
	s.mu.Lock()
	delete(s.data, id)
	s.mu.Unlock()
	return nil
}

func (s *Store) RevokeUser(_ context.Context, sub string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, sess := range s.data {
		if sess.User.Subject == sub {
			delete(s.data, id)
			n++
		}
	}
	return n, nil
}

func RandomString(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand failing is unrecoverable
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
