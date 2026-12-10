package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/your-username/authmesh/internal/audit"
	"github.com/your-username/authmesh/internal/auth"
	"github.com/your-username/authmesh/internal/authz"
	"github.com/your-username/authmesh/internal/config"
	"github.com/your-username/authmesh/internal/keycloak"
	"github.com/your-username/authmesh/internal/users"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	cfg := config.Load()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// OIDC discovery needs Keycloak up; give it time on first boot.
	discoverCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	store := auth.NewStore(8 * time.Hour)
	var authH *auth.Handler
	var err error
	for {
		authH, err = auth.New(discoverCtx, auth.Config{
			Issuer: cfg.Issuer, DiscoveryURL: cfg.DiscoveryURL, ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret,
			RedirectURL: cfg.RedirectURL, PostLogoutURL: cfg.PostLogoutURL, SecureCookies: cfg.SecureCookies,
		}, store)
		if err == nil {
			break
		}
		slog.Warn("waiting for keycloak", "err", err)
		select {
		case <-discoverCtx.Done():
			slog.Error("keycloak never became reachable", "err", err)
			os.Exit(1)
		case <-time.After(3 * time.Second):
		}
	}

	// Audit log (Postgres). Fail fast if the database is unreachable at startup.
	dbCtx, dbCancel := context.WithTimeout(ctx, 30*time.Second)
	defer dbCancel()
	var auditStore *audit.Store
	for {
		auditStore, err = audit.NewStore(dbCtx, cfg.DatabaseURL)
		if err == nil {
			break
		}
		slog.Warn("waiting for postgres", "err", err)
		select {
		case <-dbCtx.Done():
			slog.Error("audit database never became reachable", "err", err)
			os.Exit(1)
		case <-time.After(2 * time.Second):
		}
	}
	defer auditStore.Close()

	opa := authz.NewClient(cfg.OPAURL)
	opa.Audit = auditStore
	kc := keycloak.NewAdmin(keycloak.Config{
		BaseURL: cfg.KeycloakURL, Realm: cfg.KeycloakRealm,
		ClientID: cfg.AdminClientID, ClientSecret: cfg.AdminClientSecret,
	})
	uh := &users.Handler{Dir: kc, Sessions: store, Audit: auditStore}

	envFromPath := func(r *http.Request) authz.Resource { return authz.Resource{Environment: r.PathValue("env")} }
	usersRes := func(*http.Request) authz.Resource { return authz.Resource{Type: "users"} }
	auditRes := func(*http.Request) authz.Resource { return authz.Resource{Type: "audit"} }

	// protect = must be logged in, then OPA must allow (action, resource).
	protect := func(action string, res func(*http.Request) authz.Resource, h http.HandlerFunc) http.Handler {
		return authH.RequireAuth(opa.Require(action, res)(h))
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", index)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })
	mux.HandleFunc("GET /auth/login", authH.Login)
	mux.HandleFunc("GET /auth/callback", authH.Callback)
	mux.HandleFunc("GET /auth/logout", authH.Logout)

	mux.Handle("GET /api/me", authH.RequireAuth(http.HandlerFunc(me)))
	mux.Handle("GET /api/resources/{env}", protect("read", envFromPath, resource("read")))
	mux.Handle("PUT /api/resources/{env}", protect("write", envFromPath, resource("write")))

	// Phase 3: user lifecycle (admins only, enforced by OPA)
	mux.Handle("GET /api/v1/users", protect("read", usersRes, uh.List))
	mux.Handle("POST /api/v1/users", protect("create", usersRes, uh.Create))
	mux.Handle("POST /api/v1/users/{id}/deactivate", protect("deactivate", usersRes, uh.Deactivate))
	mux.Handle("POST /api/v1/users/{id}/activate", protect("activate", usersRes, uh.Activate))
	mux.Handle("GET /api/v1/audit", protect("read", auditRes, audit.ListHandler(auditStore)))
	mux.HandleFunc("GET /admin", adminPage) // static page; its API calls are protected above

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		slog.Info("authmesh listening", "addr", cfg.Addr, "issuer", cfg.Issuer, "opa", cfg.OPAURL)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("server failed", "err", err)
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	slog.Info("shutting down")
	shutdownCtx, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel2()
	_ = srv.Shutdown(shutdownCtx)
}

func me(w http.ResponseWriter, r *http.Request) {
	u, _ := auth.UserFrom(r.Context())
	writeJSON(w, http.StatusOK, u)
}

func resource(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, _ := auth.UserFrom(r.Context())
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "user": u.Username, "action": action, "environment": r.PathValue("env"),
		})
	}
}

func index(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(`<h1>AuthMesh</h1><ul>
<li><a href="/auth/login">Log in</a> &middot; <a href="/auth/logout">Log out</a></li>
<li><a href="/api/me">/api/me</a></li>
<li><a href="/api/resources/development">GET /api/resources/development</a></li>
<li><a href="/api/resources/production">GET /api/resources/production</a></li>
<li><a href="/admin">Admin: user management</a> (admins only)</li></ul>`))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
