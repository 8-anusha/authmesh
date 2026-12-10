# Phase 4: audit log

Every authorization decision and every user create/activate/deactivate is written to the
`audit_events` table in Postgres (database `authmesh`). Admins read it via `GET /api/v1/audit`
(`?limit=&type=&actor=&outcome=`) or at the bottom of `/admin`.

## What is recorded

| type | outcome values | notes |
|---|---|---|
| `authz.decision` | allow / deny / error | `error` = OPA unreachable (request was denied, fail closed). Detail holds the roles and groups the user had at decision time. |
| `user.create` / `user.activate` / `user.deactivate` | success / failure | Detail holds target, sessions revoked, errors. Passwords are never recorded. |

## Design decisions

- **Append-only**: a database trigger rejects UPDATE and DELETE. In production also REVOKE those privileges from the app role.
- **Audit failures never fail the user's request.** A failed write logs `AUDIT WRITE FAILED` with the whole event, so the application log is a fallback record. Trade-off: availability over completeness. The alternative (fail the request if the audit write fails) is the right choice for stricter compliance regimes; see ADR notes.
- **Detached write context**: a client disconnecting doesn't cancel its own audit record.
- **Migrations** are embedded SQL files applied in order under an advisory lock, so replicas starting together don't race.

## Known limitations

- Synchronous writes add one INSERT per protected request. A buffered async writer is the next step if that matters.
- Reading the audit log is itself audited, so refreshing `/admin` adds `authz.decision` rows.
- Nothing prunes old events; add partitioning or retention before running this for real.
