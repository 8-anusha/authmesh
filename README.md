# AuthMesh

Policy-driven identity and access management: **Keycloak** (OIDC) + **Go** + **Open Policy Agent** (RBAC/ABAC).

This is the Phase 1 + 2 starter: login via Authorization Code + PKCE, ID-token verification,
cookie sessions, and per-request authorization decisions from OPA that **fail closed**.

## Quickstart

```bash
# 0. one-time: set your module path (or keep it as-is for local use)
#    sed -i 's#github.com/your-username/authmesh#github.com/<you>/authmesh#g' go.mod $(grep -rl your-username --include=*.go .)

make up          # Keycloak + Postgres + OPA
make tidy        # resolve Go dependencies, creates go.sum
make run         # API on http://localhost:8081
```

Wait ~30s for Keycloak on first boot, then open <http://localhost:8081/auth/login>.

## Test users (password: `password`)

| user  | role      | group       |
|-------|-----------|-------------|
| alice | developer | engineering |
| bob   | admin     | engineering |
| carol | viewer    | finance     |
| dave  | manager   | finance     |

## Try the authorization rules

Log in as each user (use a private window or `/auth/logout` between users), then visit:

| URL                                   | alice | bob | carol | dave |
|---------------------------------------|:-----:|:---:|:-----:|:----:|
| `GET /api/resources/development`      | 200 | 200 | 200 | 200 |
| `GET /api/resources/production`       | 403 | 200 | 403 | 200 |
| `PUT /api/resources/development`      | 200 | 200 | 403 | 403 |

```bash
# PUT needs the session cookie; copy am_session from your browser devtools:
curl -X PUT -b "am_session=<value>" localhost:8081/api/resources/development
```

**Edit `policies/authz.rego`, save, and refresh**: OPA runs with `--watch`, so decisions change with no restart.

**Fail-closed demo:** `docker compose stop opa`, then request a resource. You get `503`, never `200`.
`docker compose start opa` restores service.

## Tests

```bash
make test        # Go: unit tests incl. fail-closed behaviour
make opa-test    # Rego policy tests (runs OPA in Docker)
```

## Layout

```
cmd/api/                 entrypoint, routes, graceful shutdown
internal/auth/           OIDC login, PKCE, sessions, RequireAuth middleware
internal/authz/          OPA client + Require() middleware (fail closed)
policies/                Rego policy and tests
deployments/keycloak/    importable realm (roles, groups, users, client)
```

## Design notes

- Keycloak stays the OAuth/OIDC authorization server; this service is a relying party plus policy enforcement point.
- Roles and groups arrive as flat `roles` / `groups` claims via protocol mappers defined in the realm JSON.
- Sessions are in-memory (single instance). Move to Redis/Postgres before running replicas on Kubernetes.
- The Go API runs on the host (not in Compose) so the issuer URL (`localhost:8080`) matches what the browser sees.
  When you containerise it in Phase 5, set Keycloak's hostname/frontend URL so both agree.

## Next (Phase 3+)

User lifecycle via the Keycloak Admin API (deactivate, revoke sessions via `Store.RevokeUser`),
a Postgres audit log of every decision, Dockerfile, Kubernetes, LXD runbook, CI, metrics.
