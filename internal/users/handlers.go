// Package users exposes admin APIs for user lifecycle management.
// Route-level authorization (admin only) is enforced by the OPA middleware.
package users

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"

	"github.com/your-username/authmesh/internal/auth"
	"github.com/your-username/authmesh/internal/keycloak"
)

// Directory is the subset of the Keycloak admin client the handlers need.
type Directory interface {
	ListUsers(ctx context.Context, search string) ([]keycloak.User, error)
	CreateUser(ctx context.Context, nu keycloak.NewUser) (string, error)
	SetEnabled(ctx context.Context, id string, enabled bool) error
	LogoutUser(ctx context.Context, id string) error
}

// Sessions revokes local sessions for a user (auth.Store implements this).
type Sessions interface {
	RevokeUser(sub string) int
}

type Handler struct {
	Dir      Directory
	Sessions Sessions
}

func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	users, err := h.Dir.ListUsers(r.Context(), r.URL.Query().Get("search"))
	if err != nil {
		fail(w, err)
		return
	}
	if users == nil {
		users = []keycloak.User{}
	}
	writeJSON(w, http.StatusOK, users)
}

func (h *Handler) Create(w http.ResponseWriter, r *http.Request) {
	var nu keycloak.NewUser
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&nu); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	nu.Username = strings.TrimSpace(nu.Username)
	if nu.Username == "" || len(nu.Password) < 8 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username is required and password must be at least 8 characters"})
		return
	}

	id, err := h.Dir.CreateUser(r.Context(), nu)
	if err != nil {
		if id != "" {
			slog.Error("user created but follow-up step failed", "id", id, "err", err)
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "user created but role/group assignment failed", "id": id})
			return
		}
		fail(w, err)
		return
	}
	actor, _ := auth.UserFrom(r.Context())
	slog.Info("user created", "actor", actor.Username, "target", id, "username", nu.Username)
	writeJSON(w, http.StatusCreated, map[string]string{"id": id, "username": nu.Username})
}

func (h *Handler) Deactivate(w http.ResponseWriter, r *http.Request) { h.setEnabled(w, r, false) }
func (h *Handler) Activate(w http.ResponseWriter, r *http.Request)   { h.setEnabled(w, r, true) }

// setEnabled: on deactivation we (1) disable the user in Keycloak so they can't
// log in again, (2) end their Keycloak SSO sessions, and (3) delete every local
// session, so their very next request here is rejected with 401.
func (h *Handler) setEnabled(w http.ResponseWriter, r *http.Request, enabled bool) {
	id := r.PathValue("id")
	actor, _ := auth.UserFrom(r.Context())
	if !enabled && id == actor.Subject {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "you cannot deactivate your own account"})
		return
	}

	if err := h.Dir.SetEnabled(r.Context(), id, enabled); err != nil {
		fail(w, err) // nothing changed, so don't revoke anything
		return
	}

	resp := map[string]any{"id": id, "enabled": enabled}
	if !enabled {
		if err := h.Dir.LogoutUser(r.Context(), id); err != nil {
			slog.Warn("keycloak session logout failed (user is disabled, local sessions still revoked)", "target", id, "err", err)
			resp["keycloak_logout"] = "failed"
		}
		resp["sessions_revoked"] = h.Sessions.RevokeUser(id)
	}
	slog.Info("user enabled state changed", "actor", actor.Username, "target", id, "enabled", enabled)
	writeJSON(w, http.StatusOK, resp)
}

func fail(w http.ResponseWriter, err error) {
	slog.Error("directory operation failed", "err", err)
	switch keycloak.StatusOf(err) {
	case http.StatusNotFound:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	case http.StatusConflict:
		writeJSON(w, http.StatusConflict, map[string]string{"error": "already exists"})
	default:
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "identity provider error"})
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
