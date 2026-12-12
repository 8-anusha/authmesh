# Phase 5b: sessions in Postgres

Sessions moved from process memory to a `sessions` table, which makes more than one API replica correct.

## What changed

- `auth.SessionStore` interface with two implementations: `PGStore` (used by the service) and the in-memory `Store` (tests).
- Every replica reads the same table, so a login handled by one pod works on all of them, sessions survive restarts and
  rolling updates, and `RevokeUser` (deactivation) takes effect on every replica at once.
- The cookie value is never stored: the table keeps its SHA-256 hash, so a leaked database dump cannot be replayed as cookies.
- Expired rows are invisible to lookups (`expires_at > now()`) and deleted by a background janitor.
- Migrations share one runner (`internal/pgmigrate`) that runs in a transaction behind an advisory lock, so replicas
  starting together queue up instead of racing.
- `/healthz` (liveness: process is up) is separate from `/readyz` (readiness: database reachable).
- Kubernetes: 2 replicas, HorizontalPodAutoscaler (2 to 4 on CPU), PodDisruptionBudget (`minAvailable: 1`).

## Failure behaviour

| Situation | Behaviour |
|---|---|
| Session store unreachable on a request | `503`, never treated as logged in (fail closed) |
| Session store unreachable at login | `503`, no cookie issued |
| Deactivation: Keycloak disable succeeds, session revocation fails | `500` with a clear message and an audit `failure` event; the user cannot log in again, and retrying the deactivation is safe |
| Database down | `/readyz` fails, pods leave the Service rotation |

## Demos

Rolling update with nobody logged out:

```bash
# log in via the browser, copy the am_session cookie value, then:
AM_SESSION=<value> scripts/rolling-demo.sh 60
# in another terminal:
kubectl -n authmesh rollout restart deployment/authmesh-api
```

Expected output: only `200` status codes.

Autoscaling (needs metrics-server, which `make k8s-metrics` installs on kind):

```bash
make k8s-metrics
make k8s-deploy && make k8s-wait
make k8s-load                       # three busy-loop pods
kubectl -n authmesh get hpa -w      # replicas rise from 2 towards 4
make k8s-load-stop
```

Cross-replica deactivation: log in as alice, deactivate her as bob, and alice is rejected no matter which pod
serves her next request.

## Known limitations

- The session stores the ID token (used as `id_token_hint` on logout) in a JSON column, unencrypted. Encrypt it at the
  application level, or drop it, before storing anything more sensitive.
- One extra database query per authenticated request. A short-lived in-process cache would cut that, at the cost of
  a revocation delay equal to the cache TTL; not worth it at this scale.
- The janitor runs in every replica (harmless: the delete is idempotent).
