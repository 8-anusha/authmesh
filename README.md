# AuthMesh

A policy-driven identity and access management service. **Keycloak** handles authentication (OIDC), **Open Policy Agent** makes every authorization decision, and a **Go** service ties them together with user lifecycle management and an append-only audit log.

The point of the project is the hard parts around login: what happens when a user is deactivated mid-session, what happens when the policy engine is down, and being able to prove after the fact who was allowed to do what.

![Admin page showing the user list and audit log](docs/img/admin-page.png)

## What it does

- **Login with Keycloak** using the Authorization Code flow with PKCE, state and nonce checks, and full ID token verification (signature, issuer, audience, expiry).
- **Authorization with OPA** using Rego policies for RBAC (roles) and ABAC (group and environment attributes). Policy edits take effect without restarting anything.
- **Fails closed.** If OPA is unreachable, the request is denied with `503`. It is never allowed by default.
- **User lifecycle** through the Keycloak Admin API: create, list, activate, deactivate. Deactivating a user ends their access immediately, even if they were logged in a second ago.
- **Append-only audit log** in Postgres recording every authorization decision (with the roles the user had at that moment) and every lifecycle change.

## Architecture

```mermaid
flowchart LR
    B[Browser] -->|login with PKCE| K[Keycloak]
    B -->|session cookie| A[AuthMesh API in Go]
    A -->|verify ID token using JWKS| K
    A -->|Admin API as service account| K
    A -->|allow or deny?| O[OPA with Rego policies]
    A -->|audit events| P[(Postgres)]
    K --- P
```

A protected request passes through three checks, in order:

1. **Authenticated?** A valid session cookie is required, otherwise `401`.
2. **Allowed?** The API sends OPA the user (roles, groups, active flag), the action and the resource. `403` if denied, `503` if OPA cannot answer.
3. **Recorded.** The decision is written to the audit log whatever the outcome.

Keycloak stays the OAuth/OIDC authorization server. This service is a relying party and a policy enforcement point; it does not issue tokens itself.

## Quickstart

Prerequisites: Docker (Docker Desktop, Colima or OrbStack), Go 1.22+, and `make`.

```bash
make up          # Keycloak + Postgres + OPA (Postgres creates the app database on first run)
make tidy        # resolve Go dependencies
make run         # API on http://localhost:8081
```

Wait about 30 seconds for Keycloak on the first boot, then open <http://localhost:8081/auth/login>.

If you already had a Postgres volume from an earlier version, create the app database once:

```bash
docker compose exec postgres psql -U authmesh -d keycloak -c "CREATE DATABASE authmesh;"
```

### Test users (password: `password`)

| user  | role      | group       |
|-------|-----------|-------------|
| alice | developer | engineering |
| bob   | admin     | engineering |
| carol | viewer    | finance     |
| dave  | manager   | finance     |

These are **development credentials only**. The realm file also contains dev client secrets. Replace all of them before any real deployment.

## Try it

### Authorization rules

Log in as each user (use a private window, or visit `/auth/logout` between users), then request:

| Request                          | alice | bob | carol | dave |
|----------------------------------|:-----:|:---:|:-----:|:----:|
| `GET /api/resources/development` | 200 | 200 | 200 | 200 |
| `GET /api/resources/production`  | 403 | 200 | 403 | 200 |
| `PUT /api/resources/development` | 200 | 200 | 403 | 403 |
| `GET /api/v1/users`, `GET /api/v1/audit` | 403 | 200 | 403 | 403 |

![alice gets 403 on production](docs/img/authz-deny.png)

Edit `policies/authz.rego`, save, and refresh. OPA runs with `--watch`, so the decision changes with no restart.

### Demo: deactivating a user cuts access immediately

1. In a normal window, log in as `alice` and open `/api/resources/development` (200).
2. In a private window, log in as `bob` and open `/admin`.
3. Click **Deactivate** next to alice.
4. Refresh alice's window: she now gets **401**, although her session was valid seconds earlier.
5. Try to log in as alice again: Keycloak refuses, because the account is disabled.
6. Click **Activate** and she can log in again.

![alice is rejected after deactivation](docs/img/deactivate-401.png)

Deactivation does three things in order: disables the user in Keycloak, ends their Keycloak SSO sessions, and deletes every local session. If the first step fails, nothing is revoked and the error is returned.

### Demo: the policy engine goes down

```bash
docker compose stop opa      # then request any protected resource
docker compose start opa
```

You get `503 authorization unavailable`, never `200`, and the audit log records an `error` outcome for each denied request.

![503 when OPA is stopped](docs/img/fail-closed-503.png)

### Reading the audit log

Admins can see recent events at the bottom of `/admin`, or through the API:

```
GET /api/v1/audit?limit=50&actor=alice&type=authz.decision&outcome=deny
```

Or query Postgres directly:

```bash
docker compose exec postgres psql -U authmesh -d authmesh \
  -c "select at, event_type, actor_username, action, resource, outcome, detail from audit_events order by id desc limit 10;"
```

![audit_events rows in Postgres](docs/img/psql-audit.png)

## API

| Method and path | Who | Purpose |
|---|---|---|
| `GET /auth/login`, `/auth/callback`, `/auth/logout` | anyone | OIDC login and logout |
| `GET /api/me` | logged in | the caller's identity and roles |
| `GET /api/resources/{development\|production}` | per policy | sample protected resource (read) |
| `PUT /api/resources/{development\|production}` | per policy | sample protected resource (write) |
| `GET /api/v1/users?search=` | admin | list users |
| `POST /api/v1/users` | admin | create a user, optionally with roles and groups |
| `POST /api/v1/users/{id}/deactivate` | admin | disable user and revoke their sessions |
| `POST /api/v1/users/{id}/activate` | admin | re-enable user |
| `GET /api/v1/audit` | admin | read the audit log |
| `GET /admin` | page is public, its API calls are not | small demo UI |
| `GET /healthz` | anyone | liveness |

## What gets audited

| Event type | Outcomes | Notes |
|---|---|---|
| `authz.decision` | allow, deny, error | `error` means OPA was unreachable and the request was denied. Detail holds the user's roles and groups at decision time. |
| `user.create`, `user.activate`, `user.deactivate` | success, failure | Detail holds the target and, for deactivation, how many sessions were revoked. Passwords are never recorded. |

The table is append-only: a database trigger rejects `UPDATE` and `DELETE`.

## Failure behaviour

| Situation | Behaviour |
|---|---|
| OPA unreachable or erroring | Request denied with `503` (fail closed), recorded as `error` |
| OPA returns no decision | Denied |
| User deactivated | Their sessions are deleted, next request is `401`, login is refused by Keycloak |
| Keycloak Admin API fails during deactivation | `502`, nothing is revoked |
| Keycloak unreachable at startup | API retries discovery for 60 seconds, then exits |
| Postgres unreachable at startup | API retries for 30 seconds, then exits |
| Audit write fails at runtime | The request still succeeds; the failure is logged as `AUDIT WRITE FAILED` with the full event, so the application log is a fallback record |

The last row is a deliberate trade-off: availability over completeness. Strict compliance regimes would choose the opposite, and the change is small. See `docs/phase4.md`.

## Tests

```bash
make test        # Go unit tests (including fail-closed and revocation behaviour)
make opa-test    # Rego policy tests, run in Docker

# Integration test against real Postgres (uses a throwaway schema)
AUTHMESH_TEST_DSN=postgres://authmesh:authmesh@localhost:5432/authmesh go test ./internal/audit -count=1 -v
```

![All tests passing](docs/img/tests-pass.png)

Highlights: OPA outage returns 503 and never runs the handler; a revoked session is rejected on the next request; the audit log refuses `UPDATE` and `DELETE`; an audit outage does not break authorization or deactivation; passwords never appear in audit detail.

## Project layout

```
cmd/api/                 entrypoint, routes, admin demo page, graceful shutdown
internal/auth/           OIDC login, PKCE, sessions, RequireAuth middleware
internal/authz/          OPA client and Require() middleware (fail closed, audited)
internal/keycloak/       Keycloak Admin API client (service account)
internal/users/          user lifecycle handlers
internal/audit/          audit store, migrations, read API
policies/                Rego policy and tests
deployments/keycloak/    importable realm: roles, groups, users, clients
deployments/postgres/    creates the app database on first run
docs/                    design notes per phase
```

## Design decisions

- **Keycloak instead of writing authentication myself.** Token issuance and credential handling are security-critical and well solved; the interesting work is integrating them correctly.
- **OPA instead of hard-coded checks.** Authorization rules live in Rego, are unit-tested on their own, and can change without redeploying the service.
- **Least privilege in policy.** Admins get explicit permissions (environments, user management, reading audit), not a blanket allow. There is no delete permission for users, and nobody can write to the audit log through the API.
- **Sessions are server-side.** Revocation is a map delete, which is what makes "deactivated means locked out now" possible without waiting for token expiry.
- **Modular monolith.** One Go service with clear package boundaries; splitting it would add operational cost with no benefit at this size.

## Known limitations

- **Sessions are in memory**, so revocation works within one process. Running several replicas needs a shared session store (Redis or Postgres) or a revocation event.
- **Audit writes are synchronous** (one insert per protected request) and best-effort, as described above.
- **No CSRF tokens** on state-changing endpoints; the session cookie is `SameSite=Lax`, which blocks cross-site POSTs in current browsers, but a production deployment should add tokens.
- **Development setup only**: HTTP, `Secure` cookies off, static secrets, Keycloak in `start-dev` mode.
- Policies are files on disk; dynamic policy management and versioning are not built yet.
- The Go module path is still a placeholder (`github.com/your-username/authmesh`).

## Roadmap

- [x] Phase 1: OIDC login with Keycloak (Authorization Code + PKCE)
- [x] Phase 2: OPA authorization (RBAC and ABAC), fail closed
- [x] Phase 3: user lifecycle and session revocation
- [x] Phase 4: append-only audit log
- [ ] Phase 5: Dockerfile and Kubernetes deployment
- [ ] Phase 6: LXD lab, CI pipeline, metrics
- [ ] Later: shared session store, policy versioning, just-in-time access
