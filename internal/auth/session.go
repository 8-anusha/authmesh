package auth

import (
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
	// Active is always true for a live session in Phase 1/2.
	// Phase 3 will refresh this from Keycloak / the DB so deactivation takes effect.
	Active bool `json:"active"`
}

type Session struct {
	User    User
	IDToken string
	Expires time.Time
}

// Store is an in-memory session store. Fine for a single instance; swap for
// Redis/Postgres when you run multiple replicas.
type Store struct {
	mu   sync.Mutex
	data map[string]Session
	ttl  time.Duration
}

func NewStore(ttl time.Duration) *Store {
	return &Store{data: make(map[string]Session), ttl: ttl}
}

func (s *Store) Create(sess Session) string {
	id := RandomString(32)
	sess.Expires = time.Now().Add(s.ttl)
	s.mu.Lock()
	s.data[id] = sess
	s.mu.Unlock()
	return id
}

func (s *Store) Get(id string) (Session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.data[id]
	if !ok {
		return Session{}, false
	}
	if time.Now().After(sess.Expires) {
		delete(s.data, id)
		return Session{}, false
	}
	return sess, true
}

func (s *Store) Delete(id string) {
	s.mu.Lock()
	delete(s.data, id)
	s.mu.Unlock()
}

// RevokeUser removes every session belonging to a user (used by deactivation in Phase 3).
func (s *Store) RevokeUser(sub string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, sess := range s.data {
		if sess.User.Subject == sub {
			delete(s.data, id)
			n++
		}
	}
	return n
}

func RandomString(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand failing is unrecoverable
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
