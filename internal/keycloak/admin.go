// Package keycloak is a small client for the Keycloak Admin REST API.
// It authenticates as a service account (client credentials); the oauth2
// transport fetches and refreshes the access token automatically.
package keycloak

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"golang.org/x/oauth2/clientcredentials"
)

type Config struct {
	BaseURL      string // e.g. http://localhost:8080
	Realm        string // e.g. authmesh
	ClientID     string
	ClientSecret string
}

type User struct {
	ID        string `json:"id"`
	Username  string `json:"username"`
	Email     string `json:"email,omitempty"`
	FirstName string `json:"firstName,omitempty"`
	LastName  string `json:"lastName,omitempty"`
	Enabled   bool   `json:"enabled"`
}

type NewUser struct {
	Username  string   `json:"username"`
	Email     string   `json:"email"`
	FirstName string   `json:"firstName"`
	LastName  string   `json:"lastName"`
	Password  string   `json:"password"`
	Roles     []string `json:"roles"`
	Groups    []string `json:"groups"`
}

// APIError is returned when Keycloak answers with a non-2xx status.
type APIError struct {
	Status int
	Body   string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("keycloak admin API returned %d: %s", e.Status, e.Body)
}

// StatusOf returns the Keycloak HTTP status behind err, or 0 if err is not an APIError.
func StatusOf(err error) int {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Status
	}
	return 0
}

type Admin struct {
	base  string
	realm string
	http  *http.Client
}

func NewAdmin(cfg Config) *Admin {
	base := strings.TrimRight(cfg.BaseURL, "/")
	cc := clientcredentials.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		TokenURL:     fmt.Sprintf("%s/realms/%s/protocol/openid-connect/token", base, url.PathEscape(cfg.Realm)),
	}
	c := cc.Client(context.Background())
	c.Timeout = 10 * time.Second
	return &Admin{base: base, realm: cfg.Realm, http: c}
}

func (a *Admin) do(ctx context.Context, method, p string, in, out any) (http.Header, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(b)
	}
	u := fmt.Sprintf("%s/admin/realms/%s%s", a.base, url.PathEscape(a.realm), p)
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("keycloak admin request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, &APIError{Status: resp.StatusCode, Body: strings.TrimSpace(string(b))}
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			return nil, fmt.Errorf("decode keycloak response: %w", err)
		}
	}
	return resp.Header, nil
}

func (a *Admin) ListUsers(ctx context.Context, search string) ([]User, error) {
	q := url.Values{}
	q.Set("max", "100")
	if search != "" {
		q.Set("search", search)
	}
	var users []User
	if _, err := a.do(ctx, http.MethodGet, "/users?"+q.Encode(), nil, &users); err != nil {
		return nil, err
	}
	return users, nil
}

// CreateUser validates roles and groups first (so a typo leaves no half-created
// user), then creates the user and assigns roles and groups.
// If it fails after the user exists, the returned id is non-empty.
func (a *Admin) CreateUser(ctx context.Context, nu NewUser) (string, error) {
	roleReps := make([]map[string]any, 0, len(nu.Roles))
	for _, name := range nu.Roles {
		var rep map[string]any
		if _, err := a.do(ctx, http.MethodGet, "/roles/"+url.PathEscape(name), nil, &rep); err != nil {
			return "", fmt.Errorf("role %q: %w", name, err)
		}
		roleReps = append(roleReps, rep)
	}

	groupIDs := make([]string, 0, len(nu.Groups))
	for _, name := range nu.Groups {
		var found []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		q := url.Values{}
		q.Set("search", name)
		q.Set("exact", "true")
		if _, err := a.do(ctx, http.MethodGet, "/groups?"+q.Encode(), nil, &found); err != nil {
			return "", fmt.Errorf("group %q: %w", name, err)
		}
		id := ""
		for _, g := range found {
			if g.Name == name {
				id = g.ID
			}
		}
		if id == "" {
			return "", &APIError{Status: http.StatusNotFound, Body: "group not found: " + name}
		}
		groupIDs = append(groupIDs, id)
	}

	body := map[string]any{
		"username":      nu.Username,
		"email":         nu.Email,
		"firstName":     nu.FirstName,
		"lastName":      nu.LastName,
		"enabled":       true,
		"emailVerified": true,
	}
	if nu.Password != "" {
		body["credentials"] = []map[string]any{{"type": "password", "value": nu.Password, "temporary": false}}
	}
	hdr, err := a.do(ctx, http.MethodPost, "/users", body, nil)
	if err != nil {
		return "", err
	}
	loc := hdr.Get("Location")
	if loc == "" {
		return "", errors.New("keycloak did not return the new user's location")
	}
	id := path.Base(loc)

	if len(roleReps) > 0 {
		if _, err := a.do(ctx, http.MethodPost, "/users/"+id+"/role-mappings/realm", roleReps, nil); err != nil {
			return id, fmt.Errorf("assign roles: %w", err)
		}
	}
	for _, gid := range groupIDs {
		if _, err := a.do(ctx, http.MethodPut, "/users/"+id+"/groups/"+gid, nil, nil); err != nil {
			return id, fmt.Errorf("assign group: %w", err)
		}
	}
	return id, nil
}

// SetEnabled enables or disables a user. It reads the full representation and
// writes it back so Keycloak's user-profile validation doesn't reject a partial update.
func (a *Admin) SetEnabled(ctx context.Context, id string, enabled bool) error {
	p := "/users/" + url.PathEscape(id)
	var rep map[string]any
	if _, err := a.do(ctx, http.MethodGet, p, nil, &rep); err != nil {
		return err
	}
	rep["enabled"] = enabled
	_, err := a.do(ctx, http.MethodPut, p, rep, nil)
	return err
}

// LogoutUser ends all of the user's Keycloak SSO sessions.
func (a *Admin) LogoutUser(ctx context.Context, id string) error {
	_, err := a.do(ctx, http.MethodPost, "/users/"+url.PathEscape(id)+"/logout", nil, nil)
	return err
}
