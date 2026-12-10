# Phase 5: containers and Kubernetes

Everything runs in a local kind cluster: API, Keycloak, Postgres, OPA, behind ingress-nginx.

| URL | What |
|---|---|
| http://authmesh.localtest.me:8000/ | the app |
| http://keycloak.localtest.me:8000/ | Keycloak (admin / admin) |

`*.localtest.me` resolves to 127.0.0.1 in public DNS and kind maps localhost:8000 to the ingress controller.
If your DNS blocks it, add to `/etc/hosts`: `127.0.0.1 authmesh.localtest.me keycloak.localtest.me`.

## The issuer problem (and how it is solved)

OIDC tokens carry an `iss` claim that must match exactly what the relying party expects. In a cluster the browser
reaches Keycloak at `keycloak.localtest.me:8000`, but a pod reaches it at `http://keycloak:8080`. Two different
URLs for one issuer is the classic way OIDC breaks on Kubernetes.

- Keycloak: `KC_HOSTNAME` pins the public URL (used as issuer and for browser redirects) and
  `KC_HOSTNAME_BACKCHANNEL_DYNAMIC=true` lets in-cluster callers get token and JWKS endpoints on the internal URL.
- Go service: `OIDC_DISCOVERY_URL` (internal) is used to fetch discovery, while `KEYCLOAK_ISSUER` (public) is the
  issuer tokens are validated against (go-oidc `InsecureIssuerURLContext`).

Local (docker compose) runs leave `OIDC_DISCOVERY_URL` unset and behave exactly as before.

## Container image

Multi-stage build: Go compiled with `CGO_ENABLED=0`, copied into `distroless/static:nonroot`. No shell, no package
manager, non-root user. The pod additionally drops all capabilities, forbids privilege escalation and uses a
read-only root filesystem.

## Rolling updates

`maxSurge: 1, maxUnavailable: 0`: a new pod must pass its readiness probe before the old one is stopped.
With the in-memory session store a restart still logs everyone out (see limitations).

## Known limitations

- **One API replica.** Sessions are in memory; a second replica would not see sessions created by the first, and
  deactivation would only revoke sessions on one pod. Moving sessions to Postgres is the next step and is what
  makes replicas, HPA and seamless rolling updates correct.
- Keycloak runs in `start-dev` mode (backed by Postgres); use `start` with TLS for anything real.
- Secrets are plain dev values in `01-secrets.yaml`.
- NetworkPolicies are optional (`make k8s-netpol`) and only enforced if the CNI supports them.
