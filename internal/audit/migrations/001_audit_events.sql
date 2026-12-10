CREATE TABLE audit_events (
    id             bigserial   PRIMARY KEY,
    at             timestamptz NOT NULL DEFAULT now(),
    event_type     text        NOT NULL,
    actor_sub      text        NOT NULL DEFAULT '',
    actor_username text        NOT NULL DEFAULT '',
    action         text        NOT NULL DEFAULT '',
    resource_type  text        NOT NULL DEFAULT '',
    resource       text        NOT NULL DEFAULT '',
    outcome        text        NOT NULL DEFAULT '',
    detail         jsonb       NOT NULL DEFAULT '{}'
);

CREATE INDEX audit_events_at_idx    ON audit_events (at DESC);
CREATE INDEX audit_events_actor_idx ON audit_events (actor_username);

-- Append-only: block UPDATE and DELETE. A deterrent against accidents and casual
-- tampering; in production also REVOKE UPDATE/DELETE from the app's DB role.
CREATE FUNCTION audit_events_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_events_no_change
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_immutable();
