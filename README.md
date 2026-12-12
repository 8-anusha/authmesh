# AuthMesh

![CI](https://github.com/8-anusha/authmesh/actions/workflows/ci.yml/badge.svg)

A policy-driven identity and access management service. **Keycloak** handles authentication (OIDC), **Open Policy Agent** makes every authorization decision, and a **Go** service ties them together with user lifecycle management, an append-only audit log, and Prometheus metrics. It runs on Docker Compose for development and on Kubernetes (kind) with multiple replicas.

The point of the project is the hard parts around login: what happens when a user is deactivated mid-session, what happens when the policy engine or the database is down, what happens during a rolling update, and being able to prove after the fact who was allowed to do what.

![Admin page showing the user list and audit log](docs/img/admin-page.png)

## What it does

- **Login with Keycloak** using the Authorization Code flow with PKCE, state and nonce checks, and full ID token verification (signature, issuer, audience, expiry).
- **Authorization with OPA** using Rego policies for RBAC (roles) and ABAC (group and environment attributes).
- **Fails closed.** If OPA or the session store is unreachable, the request is denied with `503`. Nothing is ever allowed by default.
- **User lifecycle** through the Keycloak Admin API: create, list, activate, deactivate. Deactivating a user ends their access immediately, on every replica, even if they were logged in a second ago.
- **Append-only audit log** in Postgres recording every authorization decision (with the roles the user had at that moment) and every lifecycle change.
- **Sessions in Postgres**, so any replica can serve any user and a rolling update does not log anyone out. Only a hash of the session cookie is stored.
- **Observability**: Prometheus metrics, a Grafana dashboard, and alert rules for the failures that matter.

## Architecture

```mermaid
flowchart LR
    B[Browser] -->|login with PKCE| K[Keycloak]
    B -->|session cookie| A[AuthMesh API in Go]
    A -->|verify ID token using JWKS| K
    A -->|Admin API as service account| K
    A -->|allow or deny?| O[OPA with Rego policies]
    A -->|sessions and audit events| P[(Postgres)]
    K --- P
    PR[Prometheus] -->|scrape metrics| A
    G[Grafana] --> PR
```

A protected request passes through three steps, in order:

1. **Authenticated?** The session cookie is looked up in Postgres, otherwise `401` (or `503` if the store cannot answer).
2. **Allowed?** The API sends OPA the user (roles, groups, active flag), the action and the resource. `403` if denied, `503` if OPA cannot answer.
3. **Recorded.** The decision is written to the audit log whatever the outcome.

Keycloak stays the OAuth/OIDC authorization server. This service is a relying party and a policy enforcement point; it does not issue tokens itself.

## Quickstart (Docker Compose)

Prerequisites: Docker (Docker Desktop, Colima or OrbStack), Go 1.22+, and `make`.

```bash
make up          # Keycloak + Postgres + OPA (Postgres creates the app database on first run)
make tidy        # resolve Go dependencies
make run         # API on http://localhost:8081, metrics on :9090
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

## Quickstart (Kubernetes with kind)

Prerequisites: Docker, [kind](https://kind.sigs.k8s.io/), `kubectl`. Stop the Compose stack first (`make down`) to free memory.

```bash
make kind-up       # cluster + ingress-nginx
make k8s-deploy    # builds the image, loads it into kind, applies the manifests
make k8s-wait      # Keycloak takes a few minutes on first start
make k8s-status
```

| URL | What |
|---|---|
| http://authmesh.localtest.me:8000/ | the app |
| http://keycloak.localtest.me:8000/ | Keycloak (admin / admin) |

`*.localtest.me` resolves to 127.0.0.1 in public DNS. If your DNS blocks that, add `127.0.0.1 authmesh.localtest.me keycloak.localtest.me` to `/etc/hosts`.

![All pods running](docs/img/k8s-status.png)

The cluster runs two API replicas behind a HorizontalPodAutoscaler (2 to 4) and a PodDisruptionBudget, with Postgres on a persistent volume, OPA, Keycloak, and an ingress. The pod runs as a non-root user on a distroless image with a read-only filesystem and all capabilities dropped. Optional default-deny NetworkPolicies are in `deployments/kubernetes/optional/`.

**The issuer problem.** OIDC tokens carry an issuer URL that must match exactly. The browser reaches Keycloak at `keycloak.localtest.me:8000` while a pod reaches it at `http://keycloak:8080`. Keycloak is configured with a fixed public hostname and a dynamic backchannel, and the Go service fetches discovery from the internal URL while validating tokens against the public issuer. Details in `docs/phase5.md`.

Useful targets: `make k8s-policies` (redeploy the Rego policy), `make k8s-monitoring` (Prometheus and Grafana), `make k8s-metrics` and `make k8s-load` (autoscaling demo), `make kind-down`.

## Try it

### Authorization rules

Log in as each user (use a private window, or visit `/auth/logout` between users), then request:

| Request                                  | alice | bob | carol | dave |
|------------------------------------------|:-----:|:---:|:-----:|:----:|
| `GET /api/resources/development`         | 200 | 200 | 200 | 200 |
| `GET /api/resources/production`          | 403 | 200 | 403 | 200 |
| `PUT /api/resources/development`         | 200 | 200 | 403 | 403 |
| `GET /api/v1/users`, `GET /api/v1/audit` | 403 | 200 | 403 | 403 |

![alice gets 403 on production](docs/img/authz-deny.png)

Policy changes: with Compose, OPA runs with `--watch`, so editing `policies/authz.rego` takes effect on save. On Kubernetes run `make k8s-policies`, which updates the ConfigMap and restarts OPA.

### Demo: deactivating a user cuts access immediately

1. In a normal window, log in as `alice` and open `/api/resources/development` (200).
2. In a private window, log in as `bob` and open `/admin`.
3. Click **Deactivate** next to alice.
4. Refresh alice's window: she now gets **401**, although her session was valid seconds earlier. On Kubernetes this holds whichever replica serves the request.
5. Try to log in as alice again: Keycloak refuses, because the account is disabled.
6. Click **Activate** and she can log in again.

![alice is rejected after deactivation](docs/img/deactivate-401.png)

Deactivation does three things in order: disables the user in Keycloak, ends their Keycloak SSO sessions, and deletes every session in Postgres. If the first step fails, nothing is revoked. If revocation fails after the user was disabled, the API returns an error and records a failure (the user cannot log in again, and retrying is safe).

### Demo: the policy engine goes down

```bash
docker compose stop opa      # Kubernetes: kubectl -n authmesh scale deploy/opa --replicas=0
# request any protected resource, then restore:
docker compose start opa     # Kubernetes: kubectl -n authmesh scale deploy/opa --replicas=1
```

You get `503 authorization unavailable`, never `200`, and the audit log records an `error` outcome for each denied request.

![503 when OPA is stopped](docs/img/fail-closed-503.png)

### Demo: rolling update with nobody logged out

Log in, copy the `am_session` cookie value from your browser's devtools, then:

```bash
(sleep 5; kubectl -n authmesh rollout restart deployment/authmesh-api) & \
AM_SESSION=<cookie value> scripts/rolling-demo.sh 90
```

Result across two restarts under continuous load (about 10 requests per second): **1,345 of 1,345 requests succeeded and no user was logged out.** An earlier run saw 3 transient connection errors out of 627 requests on the local Docker network, and a no-restart control run was clean. Before sessions moved into Postgres, the same restart turned every session into a `401`.

![Rolling restart summary](docs/img/rolling-update.png)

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

## Observability

Metrics are served on an internal port (`:9090`) that the ingress does not route to. Label values always come from small fixed sets: a raw URL path or username as a label would create unbounded time series.

| Metric | Why it exists |
|---|---|
| `authmesh_http_requests_total`, `authmesh_http_request_duration_seconds` | traffic, errors and latency per route pattern |
| `authmesh_authz_decisions_total{action,resource_type,outcome}` | allow, deny and error patterns |
| `authmesh_opa_request_duration_seconds`, `authmesh_opa_errors_total` | policy engine health; every error is a denied request |
| `authmesh_audit_write_failures_total` | the alarm for audit gaps (audit writes are best-effort, see below) |
| `authmesh_session_store_errors_total` | session lookups failing, users being denied |
| `authmesh_sessions_revoked_total` | sessions deleted by deactivation |

`make k8s-monitoring` deploys Prometheus (with alert rules for audit write failures, OPA outages and session store errors) and Grafana with a provisioned dashboard:

```bash
kubectl -n authmesh port-forward svc/grafana 3000:3000    # http://localhost:3000
```

![Grafana dashboard](docs/img/grafana-dashboard.png)

## CI

GitHub Actions (`.github/workflows/ci.yml`) runs on every push and pull request:

- `go mod verify` and a `go mod tidy` drift check, `gofmt`, `go vet`
- all tests with the race detector, **including the Postgres integration tests** (service container)
- golangci-lint, and `govulncheck` (informational)
- Rego policy tests
- Kubernetes manifest validation (kubeconform)
- image build and a Trivy scan that fails on fixable HIGH or CRITICAL findings
- on `main` only: publish the image to GHCR

Dependabot opens weekly update PRs for Go modules, the Dockerfile and the Actions.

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
| `GET /healthz`, `GET /readyz` | anyone | liveness; readiness (database reachable) |

## What gets audited

| Event type | Outcomes | Notes |
|---|---|---|
| `authz.decision` | allow, deny, error | `error` means OPA was unreachable and the request was denied. Detail holds the user's roles and groups at decision time. |
| `user.create`, `user.activate`, `user.deactivate` | success, failure | Detail holds the target and, for deactivation, how many sessions were revoked. Passwords are never recorded. |

The table is append-only: a database trigger rejects `UPDATE` and `DELETE`.

## Failure behaviour

| Situation | Behaviour |
|---|---|
| OPA unreachable or erroring | Request denied with `503` (fail closed), recorded as `error`, counted in `authmesh_opa_errors_total` |
| OPA returns no decision | Denied |
| Session store unreachable | `503`, never treated as logged in; `/readyz` fails so the pod leaves the Service rotation |
| User deactivated | Their sessions are deleted on every replica, next request is `401`, login is refused by Keycloak |
| Keycloak Admin API fails during deactivation | `502`, nothing is revoked |
| User disabled but session revocation fails | `500`, audit `failure` event; the user cannot log in again, and retrying is safe |
| Keycloak unreachable at startup | API retries discovery for 60 seconds, then exits |
| Postgres unreachable at startup | API retries for 30 seconds, then exits |
| Audit write fails at runtime | The request still succeeds; the failure is logged as `AUDIT WRITE FAILED` with the full event and counted in `authmesh_audit_write_failures_total` (alert rule included) |

The last row is a deliberate trade-off: availability over completeness, made safe by the alarm. Strict compliance regimes would choose the opposite, and the change is small. See `docs/phase4.md`.

## Tests

```bash
make test               # Go unit tests (including fail-closed and revocation behaviour)
make opa-test           # Rego policy tests, run in Docker
make test-integration   # real-Postgres tests (throwaway schemas); needs `make up` or any Postgres
```

![All tests passing](docs/img/tests-pass.png)

Highlights: an OPA outage returns 503 and never runs the handler; a revoked session is rejected on the next request; a session created on one "replica" is valid on another and revoking it on one revokes it on both; only a hash of the session cookie is stored; the audit log refuses `UPDATE` and `DELETE`; an audit outage does not break authorization or deactivation; passwords never appear in audit detail.

## Project layout

```
cmd/api/                  entrypoint, routes, admin demo page, graceful shutdown
internal/auth/            OIDC login, PKCE, Postgres session store, RequireAuth middleware
internal/authz/           OPA client and Require() middleware (fail closed, audited)
internal/keycloak/        Keycloak Admin API client (service account)
internal/users/           user lifecycle handlers
internal/audit/           audit store, migrations, read API
internal/pgmigrate/       shared SQL migration runner (transactional, advisory lock)
internal/metrics/         Prometheus metrics and HTTP instrumentation
policies/                 Rego policy and tests
deployments/keycloak/     importable realm: roles, groups, users, clients
deployments/kubernetes/   manifests (plus monitoring/ and optional/ network policies)
deployments/kind/         kind cluster config
deployments/monitoring/   Grafana dashboard
scripts/                  rolling-update demo
docs/                     design notes per phase
```

## Design decisions

- **Keycloak instead of writing authentication myself.** Token issuance and credential handling are security-critical and well solved; the interesting work is integrating them correctly.
- **OPA instead of hard-coded checks.** Authorization rules live in Rego, are unit-tested on their own, and can change without redeploying the service.
- **Least privilege in policy.** Admins get explicit permissions (environments, user management, reading audit), not a blanket allow. There is no delete permission for users, and nobody can write to the audit log through the API.
- **Server-side sessions in Postgres.** Revocation is a row delete, which makes "deactivated means locked out now" work on every replica without waiting for token expiry. The cookie value is never stored, only its SHA-256.
- **Fail closed everywhere a decision depends on a dependency.** If the policy engine or the session store cannot answer, the answer is no.
- **Modular monolith.** One Go service with clear package boundaries; splitting it would add operational cost with no benefit at this size.

## Known limitations

- **One extra database query per authenticated request** for the session lookup. A short in-process cache would remove it, at the cost of a revocation delay equal to the cache TTL.
- **The session row stores the ID token** (needed as `id_token_hint` on logout) unencrypted. Encrypt it or drop it before storing anything more sensitive.
- **Audit writes are synchronous** (one insert per protected request) and best-effort.
- **No CSRF tokens** on state-changing endpoints; the session cookie is `SameSite=Lax`, which blocks cross-site POSTs in current browsers, but a production deployment should add tokens.
- **Development setup only**: HTTP, `Secure` cookies off, static secrets in manifests, Keycloak in `start-dev` mode, a single OPA replica, no Alertmanager (alerts are visible in Prometheus but notify nobody).
- Policies are files (a ConfigMap on Kubernetes); dynamic policy management and versioning are not built yet.
- The OPA image tag in the manifests is `latest`; pin it to a version verified on your architecture.
- The Go module path is still a placeholder (`github.com/your-username/authmesh`).

## Roadmap

- [x] OIDC login with Keycloak (Authorization Code + PKCE)
- [x] OPA authorization (RBAC and ABAC), fail closed
- [x] User lifecycle and session revocation
- [x] Append-only audit log
- [x] Docker image and Kubernetes deployment (ingress, probes, HPA, PDB)
- [x] Sessions in Postgres, multiple replicas, rolling updates without logouts
- [x] CI pipeline, Prometheus metrics, Grafana dashboard
- [ ] LXD lab: system containers and VMs, snapshots, running the stack under systemd
- [ ] Architecture decision records
- [ ] Later: policy versioning, just-in-time access

## License

See `LICENSE`.
