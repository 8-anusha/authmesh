-- Runs once when the Postgres volume is first created.
-- (Keycloak uses the "keycloak" database; the AuthMesh app gets its own.)
CREATE DATABASE authmesh;
