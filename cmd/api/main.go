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
	"github.com/your-username/authmesh/internal/metrics"
	"github.com/your-username/authmesh/internal/users"
)

const sessionTTL = 8 * time.Hour

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	cfg := config.Load()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Postgres holds the audit log and the sessions. Retry briefly at startup, then give up.
	dbCtx, dbCancel := context.WithTimeout(ctx, 30*time.Second)
	defer dbCancel()
	auditStore := waitFor(dbCtx, "postgres (audit)", 2*time.Second, func(c context.Context) (*audit.Store, error) {
		return audit.NewStore(c, cfg.DatabaseURL)
	})
	defer auditStore.Close()
	sessions := waitFor(dbCtx, "postgres (sessions)", 2*time.Second, func(c context.Context) (*auth.PGStore, error) {
		return auth.NewPGStore(c, cfg.DatabaseURL, sessionTTL)
	})
	defer sessions.Close()
	go sessions.RunJanitor(ctx, 10*time.Minute)

	// OIDC discovery needs Keycloak up; give it time on first boot.
	discoverCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	authH := waitFor(discoverCtx, "keycloak", 3*time.Second, func(c context.Context) (*auth.Handler, error) {
		return auth.New(c, auth.Config{
			Issuer: cfg.Issuer, DiscoveryURL: cfg.DiscoveryURL, ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret,
			RedirectURL: cfg.RedirectURL, PostLogoutURL: cfg.PostLogoutURL, SecureCookies: cfg.SecureCookies,
		}, sessions)
	})

	opa := authz.NewClient(cfg.OPAURL)
	opa.Audit = auditStore
	kc := keycloak.NewAdmin(keycloak.Config{
		BaseURL: cfg.KeycloakURL, Realm: cfg.KeycloakRealm,
		ClientID: cfg.AdminClientID, ClientSecret: cfg.AdminClientSecret,
	})
	uh := &users.Handler{Dir: kc, Sessions: sessions, Audit: auditStore}

	envFromPath := func(r *http.Request) authz.Resource { return authz.Resource{Environment: r.PathValue("env")} }
	usersRes := func(*http.Request) authz.Resource { return authz.Resource{Type: "users"} }
	auditRes := func(*http.Request) authz.Resource { return authz.Resource{Type: "audit"} }

	// protect = must be logged in, then OPA must allow (action, resource).
	protect := func(action string, res func(*http.Request) authz.Resource, h http.HandlerFunc) http.Handler {
		return authH.RequireAuth(opa.Require(action, res)(h))
	}

	mux := http.NewServeMux()
	// Every route is wrapped so request counts and latency are recorded per route pattern.
	handle := func(pattern string, h http.Handler) { mux.Handle(pattern, metrics.Instrument(pattern, h)) }
	handleFunc := func(pattern string, h http.HandlerFunc) { handle(pattern, h) }
	handleFunc("GET /{$}", index)
	// Liveness: the process is up. Readiness: it can reach the database that holds sessions,
	// so a pod that can't verify sessions is taken out of rotation instead of serving 503s.
	handleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })
	handleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		pctx, pcancel := context.WithTimeout(r.Context(), time.Second)
		defer pcancel()
		if err := sessions.Ping(pctx); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "database unavailable"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
	})
	handleFunc("GET /auth/login", authH.Login)
	handleFunc("GET /auth/callback", authH.Callback)
	handleFunc("GET /auth/logout", authH.Logout)

	handle("GET /api/me", authH.RequireAuth(http.HandlerFunc(me)))
	handle("GET /api/resources/{env}", protect("read", envFromPath, resource("read")))
	handle("PUT /api/resources/{env}", protect("write", envFromPath, resource("write")))

	// User lifecycle and audit log (admins only, enforced by OPA)
	handle("GET /api/v1/users", protect("read", usersRes, uh.List))
	handle("POST /api/v1/users", protect("create", usersRes, uh.Create))
	handle("POST /api/v1/users/{id}/deactivate", protect("deactivate", usersRes, uh.Deactivate))
	handle("POST /api/v1/users/{id}/activate", protect("activate", usersRes, uh.Activate))
	handle("GET /api/v1/audit", protect("read", auditRes, audit.ListHandler(auditStore)))
	handleFunc("GET /admin", adminPage) // static page; its API calls are protected above

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	// Metrics are served on a separate internal port so they are never reachable through the ingress.
	metricsMux := http.NewServeMux()
	metricsMux.Handle("GET /metrics", metrics.Handler())
	metricsSrv := &http.Server{Addr: cfg.MetricsAddr, Handler: metricsMux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		slog.Info("metrics listening", "addr", cfg.MetricsAddr)
		if err := metricsSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("metrics server failed (the API keeps running)", "err", err)
		}
	}()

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
	_ = metricsSrv.Shutdown(shutdownCtx)
}

// waitFor retries fn until it succeeds or ctx expires (then exits the process).
func waitFor[T any](ctx context.Context, name string, every time.Duration, fn func(context.Context) (T, error)) T {
	for {
		v, err := fn(ctx)
		if err == nil {
			return v
		}
		slog.Warn("waiting for "+name, "err", err)
		select {
		case <-ctx.Done():
			slog.Error(name+" never became reachable", "err", err)
			os.Exit(1)
		case <-time.After(every):
		}
	}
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
