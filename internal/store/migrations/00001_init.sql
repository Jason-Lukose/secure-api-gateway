-- Runs as gateway_owner. The roles themselves are created outside (locally by
-- deploy/local/initdb.sql, in the cloud by Terraform).
--
-- There is no Down section on purpose: it would drop every table. Before launch,
-- reset by dropping and recreating the database.

-- +goose Up

-- Nothing is allowed until it is granted below (deny by default).
-- +goose StatementBegin
DO $$
BEGIN
  EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database());
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO gateway_admin, gateway_app', current_database());
END
$$;
-- +goose StatementEnd
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO gateway_admin, gateway_app;

-- Lets the exclusion constraint on routes compare text with = and <>.
CREATE EXTENSION IF NOT EXISTS btree_gist;

ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

CREATE TABLE tenants (
    -- Never empty: row security relies on '' matching no tenant.
    id text PRIMARY KEY CHECK (id ~ '^[a-z0-9][a-z0-9_-]*$')
);

CREATE TABLE issuers (
    tenant_id            text    PRIMARY KEY REFERENCES tenants (id),
    url                  text    NOT NULL CHECK (url LIKE 'https://%'),
    jwks_url             text    NOT NULL CHECK (jwks_url LIKE 'https://%'),
    audience             text    NOT NULL CHECK (audience <> ''),
    -- Public-key algorithms only (T-03). Same list as internal/config.
    algorithms           text[]  NOT NULL CHECK (
        cardinality(algorithms) > 0
        AND array_position(algorithms, NULL) IS NULL
        AND algorithms <@ ARRAY['RS256','RS384','RS512','PS256','PS384','PS512','ES256','ES384','ES512','EdDSA']
    ),
    allow_plain_jwt_type boolean NOT NULL
);

CREATE TABLE routes (
    id                       text   PRIMARY KEY CHECK (id ~ '^[a-z0-9][a-z0-9_-]*$'),
    tenant_id                text   NOT NULL REFERENCES tenants (id),
    host                     text   NOT NULL CHECK (host <> '' AND host = lower(host)),
    path_prefix              text   NOT NULL CHECK (path_prefix = '/' OR (path_prefix LIKE '/%' AND path_prefix NOT LIKE '%/')),
    policy                   text   NOT NULL CHECK (policy IN ('public', 'protected')),
    scopes                   text[] NOT NULL CHECK (array_position(scopes, NULL) IS NULL),
    rate_per_minute          bigint NOT NULL CHECK (rate_per_minute > 0),
    rate_burst               bigint NOT NULL CHECK (rate_burst > 0),
    redis_down               text   NOT NULL CHECK (redis_down IN ('auto', 'strict', 'local')),
    backend                  text   NOT NULL CHECK (backend <> ''),
    max_body_bytes           bigint NOT NULL CHECK (max_body_bytes > 0),
    -- Durations are whole nanoseconds, the unit of Go's time.Duration.
    connect_timeout_ns       bigint NOT NULL CHECK (connect_timeout_ns > 0),
    first_byte_timeout_ns    bigint NOT NULL CHECK (first_byte_timeout_ns > 0),
    response_idle_timeout_ns bigint NOT NULL CHECK (response_idle_timeout_ns > 0),
    total_timeout_ns         bigint NOT NULL CHECK (total_timeout_ns > 0),
    -- A protected route needs scopes, and a public route cannot have any.
    CONSTRAINT routes_scopes_match_policy CHECK ((policy = 'protected') = (cardinality(scopes) > 0)),
    CONSTRAINT routes_host_path_unique UNIQUE (host, path_prefix),
    -- A host belongs to exactly one tenant (T-41): no two rows may have the same
    -- host and different tenants. This holds even for concurrent inserts.
    CONSTRAINT routes_host_one_tenant EXCLUDE USING gist (host WITH =, tenant_id WITH <>)
);

CREATE TABLE clients (
    tenant_id  text        NOT NULL REFERENCES tenants (id),
    id         text        NOT NULL CHECK (id ~ '^[a-z0-9][a-z0-9_-]*$'),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);

-- The key itself is never stored, only the SHA-256 of its secret part (S-10).
CREATE TABLE api_keys (
    tenant_id  text        NOT NULL,
    -- The public part of the key. Too short to hold a whole key by mistake.
    id         text        NOT NULL CHECK (length(id) BETWEEN 1 AND 32),
    client_id  text        NOT NULL,
    hash       bytea       NOT NULL CHECK (octet_length(hash) = 32),
    scopes     text[]      NOT NULL CHECK (array_position(scopes, NULL) IS NULL),
    expires_at timestamptz,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    -- tenant_id is part of the reference, so a key can never point at another
    -- tenant's client.
    FOREIGN KEY (tenant_id, client_id) REFERENCES clients (tenant_id, id)
);

-- Row security (T-38). ENABLE applies it to other roles, FORCE also to the owner.
-- A table with row security and no matching policy shows and accepts nothing.
ALTER TABLE tenants  ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants  FORCE  ROW LEVEL SECURITY;
ALTER TABLE issuers  ENABLE ROW LEVEL SECURITY;
ALTER TABLE issuers  FORCE  ROW LEVEL SECURITY;
ALTER TABLE routes   ENABLE ROW LEVEL SECURITY;
ALTER TABLE routes   FORCE  ROW LEVEL SECURITY;
ALTER TABLE clients  ENABLE ROW LEVEL SECURITY;
ALTER TABLE clients  FORCE  ROW LEVEL SECURITY;
ALTER TABLE api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_keys FORCE  ROW LEVEL SECURITY;

-- tenants, issuers and routes are NOT limited to one tenant. The gateway has to
-- load all of them to learn which tenant a request's host belongs to, before any
-- tenant is known. So gateway_app may read every row (and write none), and
-- gateway_admin, the operator's tool, may write them. They hold no secrets.
CREATE POLICY app_read ON tenants FOR SELECT TO gateway_app USING (true);
CREATE POLICY app_read ON issuers FOR SELECT TO gateway_app USING (true);
CREATE POLICY app_read ON routes  FOR SELECT TO gateway_app USING (true);
CREATE POLICY admin_all ON tenants TO gateway_admin USING (true) WITH CHECK (true);
CREATE POLICY admin_all ON issuers TO gateway_admin USING (true) WITH CHECK (true);
CREATE POLICY admin_all ON routes  TO gateway_admin USING (true) WITH CHECK (true);

-- clients and api_keys: only the tenant named by app.tenant_id. When it was never
-- set the value is NULL, and after a transaction that set it, ''. Neither equals
-- a tenant_id, so both mean no rows and no writes.
CREATE POLICY one_tenant ON clients TO gateway_admin
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY one_tenant ON api_keys TO gateway_app, gateway_admin
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

-- The gateway only reads.
GRANT SELECT ON tenants, issuers, routes, api_keys TO gateway_app;

-- gatewayctl: exactly what internal/store/queries needs.
GRANT SELECT, INSERT ON tenants, clients, api_keys TO gateway_admin;
GRANT SELECT, INSERT, DELETE ON issuers, routes TO gateway_admin;
GRANT UPDATE (revoked_at) ON api_keys TO gateway_admin;
