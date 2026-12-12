// Package auth implements OIDC login against Keycloak: Authorization Code
// flow with PKCE, state and nonce, ID token verification, and cookie sessions.
package auth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/your-username/authmesh/internal/metrics"
)

type Config struct {
	Issuer        string
	DiscoveryURL  string // if set, fetch discovery from here but still expect tokens issued by Issuer
	ClientID      string
	ClientSecret  string
	RedirectURL   string
	PostLogoutURL string
	SecureCookies bool
}

type Handler struct {
	cfg        Config
	oauth      *oauth2.Config
	verifier   *oidc.IDTokenVerifier
	endSession string
	sessions   SessionStore
}

const (
	sessionCookie = "am_session"
	stateCookie   = "am_state"
	nonceCookie   = "am_nonce"
	pkceCookie    = "am_pkce"
)

// New performs OIDC discovery against the issuer. Keycloak must be reachable.
func New(ctx context.Context, cfg Config, store SessionStore) (*Handler, error) {
	// In Kubernetes the browser reaches Keycloak at a public URL (the issuer in
	// every token) while the pod reaches it through an internal service URL.
	// go-oidc lets us fetch discovery from the internal URL and still validate
	// tokens against the public issuer that Keycloak advertises.
	discoveryURL := cfg.Issuer
	if cfg.DiscoveryURL != "" {
		ctx = oidc.InsecureIssuerURLContext(ctx, cfg.Issuer)
		discoveryURL = cfg.DiscoveryURL
	}
	provider, err := oidc.NewProvider(ctx, discoveryURL)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery for %s: %w", cfg.Issuer, err)
	}
	var meta struct {
		EndSessionEndpoint string `json:"end_session_endpoint"`
	}
	_ = provider.Claims(&meta)

	return &Handler{
		cfg: cfg,
		oauth: &oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			RedirectURL:  cfg.RedirectURL,
			Endpoint:     provider.Endpoint(),
			Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
		},
		// The verifier checks signature (via JWKS), issuer, audience (client ID) and expiry.
		verifier:   provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}),
		endSession: meta.EndSessionEndpoint,
		sessions:   store,
	}, nil
}

// Login starts the Authorization Code + PKCE flow.
func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	state := RandomString(24)
	nonce := RandomString(24)
	verifier := oauth2.GenerateVerifier()

	h.setTempCookie(w, stateCookie, state)
	h.setTempCookie(w, nonceCookie, nonce)
	h.setTempCookie(w, pkceCookie, verifier)

	authURL := h.oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))
	http.Redirect(w, r, authURL, http.StatusFound)
}

// Callback completes the flow: validates state, exchanges the code with the
// PKCE verifier, verifies the ID token and nonce, and creates a session.
func (h *Handler) Callback(w http.ResponseWriter, r *http.Request) {
	stateC, err1 := r.Cookie(stateCookie)
	nonceC, err2 := r.Cookie(nonceCookie)
	pkceC, err3 := r.Cookie(pkceCookie)
	if err1 != nil || err2 != nil || err3 != nil {
		http.Error(w, "login session expired, start again at /auth/login", http.StatusBadRequest)
		return
	}
	if subtle.ConstantTimeCompare([]byte(stateC.Value), []byte(r.URL.Query().Get("state"))) != 1 {
		http.Error(w, "state mismatch", http.StatusBadRequest)
		return
	}
	if e := r.URL.Query().Get("error"); e != "" {
		http.Error(w, "identity provider error: "+e, http.StatusUnauthorized)
		return
	}

	tok, err := h.oauth.Exchange(r.Context(), r.URL.Query().Get("code"), oauth2.VerifierOption(pkceC.Value))
	if err != nil {
		http.Error(w, "token exchange failed", http.StatusBadGateway)
		return
	}
	rawID, ok := tok.Extra("id_token").(string)
	if !ok {
		http.Error(w, "no id_token in response", http.StatusBadGateway)
		return
	}
	idToken, err := h.verifier.Verify(r.Context(), rawID)
	if err != nil {
		http.Error(w, "invalid id_token", http.StatusUnauthorized)
		return
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(nonceC.Value)) != 1 {
		http.Error(w, "nonce mismatch", http.StatusUnauthorized)
		return
	}

	var claims struct {
		Username string   `json:"preferred_username"`
		Email    string   `json:"email"`
		Roles    []string `json:"roles"`
		Groups   []string `json:"groups"`
	}
	if err := idToken.Claims(&claims); err != nil {
		http.Error(w, "bad claims", http.StatusInternalServerError)
		return
	}

	id, err := h.sessions.Create(r.Context(), Session{
		IDToken: rawID,
		User: User{
			Subject: idToken.Subject, Username: claims.Username, Email: claims.Email,
			Roles: claims.Roles, Groups: claims.Groups, Active: true,
		},
	})
	if err != nil {
		slog.Error("could not create session", "err", err)
		http.Error(w, "session store unavailable, try again shortly", http.StatusServiceUnavailable)
		return
	}

	for _, n := range []string{stateCookie, nonceCookie, pkceCookie} {
		h.clearCookie(w, n)
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: id, Path: "/", HttpOnly: true,
		Secure: h.cfg.SecureCookies, SameSite: http.SameSiteLaxMode,
		MaxAge: int((8 * time.Hour).Seconds()),
	})
	http.Redirect(w, r, "/api/me", http.StatusFound)
}

// Logout destroys the local session and ends the Keycloak SSO session.
func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	var idHint string
	if c, err := r.Cookie(sessionCookie); err == nil {
		if sess, ok, gerr := h.sessions.Get(r.Context(), c.Value); gerr == nil && ok {
			idHint = sess.IDToken
		}
		if derr := h.sessions.Delete(r.Context(), c.Value); derr != nil {
			slog.Error("could not delete session on logout", "err", derr)
		}
	}
	h.clearCookie(w, sessionCookie)

	if h.endSession == "" {
		http.Redirect(w, r, h.cfg.PostLogoutURL, http.StatusFound)
		return
	}
	q := url.Values{}
	q.Set("post_logout_redirect_uri", h.cfg.PostLogoutURL)
	q.Set("client_id", h.cfg.ClientID)
	if idHint != "" {
		q.Set("id_token_hint", idHint)
	}
	http.Redirect(w, r, h.endSession+"?"+q.Encode(), http.StatusFound)
}

type ctxKey struct{}

// WithUser / UserFrom let handlers and tests pass the authenticated user via context.
func WithUser(ctx context.Context, u User) context.Context {
	return context.WithValue(ctx, ctxKey{}, u)
}

func UserFrom(ctx context.Context) (User, bool) {
	u, ok := ctx.Value(ctxKey{}).(User)
	return u, ok
}

// RequireAuth rejects requests without a valid session (401) and injects the user.
func (h *Handler) RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			unauthorized(w)
			return
		}
		sess, ok, err := h.sessions.Get(r.Context(), c.Value)
		if err != nil {
			// Can't verify the session, so we must not let the request through.
			metrics.SessionStoreErrors.Inc()
			slog.Error("session lookup failed, denying", "err", err)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "session store unavailable"})
			return
		}
		if !ok {
			unauthorized(w)
			return
		}
		next.ServeHTTP(w, r.WithContext(WithUser(r.Context(), sess.User)))
	})
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthenticated", "login": "/auth/login"})
}

func (h *Handler) setTempCookie(w http.ResponseWriter, name, value string) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", HttpOnly: true,
		Secure: h.cfg.SecureCookies, SameSite: http.SameSiteLaxMode, MaxAge: 600,
	})
}

func (h *Handler) clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
}
