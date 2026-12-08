// Package config loads runtime configuration from environment variables.
package config

import (
	"os"
	"strconv"
)

type Config struct {
	Addr          string
	Issuer        string
	ClientID      string
	ClientSecret  string
	RedirectURL   string
	PostLogoutURL string
	OPAURL        string
	SecureCookies bool

	// Keycloak Admin API (service account, client credentials)
	KeycloakURL       string
	KeycloakRealm     string
	AdminClientID     string
	AdminClientSecret string
}

func Load() Config {
	secure, _ := strconv.ParseBool(get("COOKIE_SECURE", "false"))
	return Config{
		Addr:          get("ADDR", ":8081"),
		Issuer:        get("KEYCLOAK_ISSUER", "http://localhost:8080/realms/authmesh"),
		ClientID:      get("OIDC_CLIENT_ID", "authmesh-api"),
		ClientSecret:  get("OIDC_CLIENT_SECRET", "dev-secret-change-me"),
		RedirectURL:   get("OIDC_REDIRECT_URL", "http://localhost:8081/auth/callback"),
		PostLogoutURL: get("POST_LOGOUT_URL", "http://localhost:8081/"),
		OPAURL:        get("OPA_URL", "http://localhost:8181"),
		SecureCookies: secure,

		KeycloakURL:       get("KEYCLOAK_URL", "http://localhost:8080"),
		KeycloakRealm:     get("KEYCLOAK_REALM", "authmesh"),
		AdminClientID:     get("ADMIN_CLIENT_ID", "authmesh-admin"),
		AdminClientSecret: get("ADMIN_CLIENT_SECRET", "dev-admin-secret-change-me"),
	}
}

func get(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
