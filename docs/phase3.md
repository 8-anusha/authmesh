# Phase 3: user lifecycle

## Demo: deactivation cuts access immediately

1. Window A (normal): log in as `alice`, open `/api/resources/development` (200).
2. Window B (private): log in as `bob` (admin), open `/admin`.
3. In window B click **Deactivate** next to alice. The API response reports `sessions_revoked`.
4. Window A: refresh. alice now gets **401**, even though her session was valid seconds ago.
5. Try logging in as alice again: Keycloak refuses (account disabled).
6. In window B click **Activate**; alice can log in again.

## API (admin only, enforced by OPA)

```
GET  /api/v1/users?search=
POST /api/v1/users                      {"username","password","email","firstName","lastName","roles":[],"groups":[]}
POST /api/v1/users/{id}/deactivate
POST /api/v1/users/{id}/activate
```

## How deactivation works

1. `SetEnabled(false)` in Keycloak: the user cannot log in again.
2. `LogoutUser`: ends their Keycloak SSO sessions.
3. `Store.RevokeUser`: deletes every local session, so the next request is 401.

If step 1 fails nothing is revoked. If step 2 fails the user is still disabled and local sessions are still revoked.

## Known limitation

Sessions are in-memory, so revocation only reaches this one process. With multiple replicas you need a shared
session store or a revocation event (Redis/Kafka); that is the "real-time revocation" stretch feature.
