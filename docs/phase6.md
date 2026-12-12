# Phase 6a: CI and metrics

## CI (`.github/workflows/ci.yml`)

| Job | What it checks |
|---|---|
| Go tests | `go mod verify`, `go mod tidy` leaves no diff, gofmt, `go vet`, all tests with `-race` including the Postgres integration tests (service container), coverage summary |
| Lint | golangci-lint: govet, staticcheck, ineffassign, unused, errcheck |
| Known vulnerabilities | `govulncheck` (informational, does not block) |
| OPA policy tests | `opa test` |
| Kubernetes manifests | kubeconform, strict schema validation |
| Build and scan image | Docker build, Trivy fails on fixable HIGH or CRITICAL findings |
| Publish image | on push to `main` only, after everything else passes: `ghcr.io/<owner>/authmesh` tagged `latest` and `sha-<commit>` |

Dependabot opens weekly PRs for Go modules, the Dockerfile base images, and Action versions.

## Metrics

Served on an internal port (`:9090`, `METRICS_ADDR`) that the ingress does not route to.

| Metric | Why it exists |
|---|---|
| `authmesh_http_requests_total{method,route,code}` | traffic and error rate per route pattern |
| `authmesh_http_request_duration_seconds{route}` | latency percentiles |
| `authmesh_authz_decisions_total{action,resource_type,outcome}` | allow/deny/error patterns |
| `authmesh_opa_request_duration_seconds` | policy engine latency |
| `authmesh_opa_errors_total` | each one is a request denied because OPA was unavailable |
| `authmesh_audit_write_failures_total` | **the alarm for audit gaps**: audit writes are best-effort, so this counter is what makes that trade-off safe to run |
| `authmesh_session_store_errors_total` | session lookups failing, users being denied |
| `authmesh_sessions_revoked_total` | sessions deleted by deactivation |

Label values are always from a small fixed set. Raw URL paths or usernames are never labels (each distinct value
would create a new time series), which is why the authorization counter uses `resource_type` rather than the
environment name taken from the URL.

## Prometheus and Grafana in the cluster

```bash
make k8s-deploy && make k8s-wait      # the API now exposes :9090 and carries scrape annotations
make k8s-monitoring
kubectl -n authmesh port-forward svc/grafana 3000:3000
```

Open http://localhost:3000 (admin / admin, or anonymous viewer): the **AuthMesh** dashboard is provisioned.
Prometheus alert rules (`AuditWritesFailing`, `OPAUnavailable`, `SessionStoreUnavailable`) are visible under
*Alerts* in the Prometheus UI (`port-forward svc/prometheus 9091:9090`). There is no Alertmanager, so they do not notify anyone yet.

## Things to try

- Generate traffic as alice and bob, then watch request rate and the allow/deny panel.
- `kubectl -n authmesh scale deploy/opa --replicas=0` and request a resource: "OPA errors" turns red and the
  `OPAUnavailable` alert fires. Scale OPA back to 1.
