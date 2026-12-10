package authmesh.authz

import rego.v1

# Fail closed: anything not explicitly allowed is denied.
default allow := false

# --- RBAC -------------------------------------------------------------

# Admins: full access to every environment.
allow if {
	input.user.active == true
	"admin" in input.user.roles
	input.resource.environment in {"development", "production"}
}

# Admins: user management (no delete; add it deliberately when you build it).
allow if {
	input.user.active == true
	"admin" in input.user.roles
	input.resource.type == "users"
	input.action in {"read", "create", "activate", "deactivate"}
}

# Admins: read the audit log (never write; it is append-only by design).
allow if {
	input.user.active == true
	"admin" in input.user.roles
	input.resource.type == "audit"
	input.action == "read"
}

# Viewers: read-only on development.
allow if {
	input.user.active == true
	"viewer" in input.user.roles
	input.action == "read"
	input.resource.environment == "development"
}

# Managers: read development and production.
allow if {
	input.user.active == true
	"manager" in input.user.roles
	input.action == "read"
	input.resource.environment in {"development", "production"}
}

# --- ABAC -------------------------------------------------------------

# Developers in the engineering group: read/write development only.
allow if {
	input.user.active == true
	"developer" in input.user.roles
	"engineering" in input.user.groups
	input.action in {"read", "write"}
	input.resource.environment == "development"
}

