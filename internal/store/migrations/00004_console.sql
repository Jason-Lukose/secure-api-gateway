-- The admin console (S-12, S-28, S-30): who may sign in, which hosts a tenant may
-- use, what was changed, and how much traffic there was.
--
-- Settings that the policies below read, always local to one transaction:
--   app.tenant_id                     the tenant, once it is known
--   app.login_issuer, app.login_email the person who is signing in
--   app.session_hash                  the session cookie's hash, in hex
-- Unset they are NULL or '', which match no row.

-- +goose Up

-- Only the operator assigns hosts, so that no admin can claim another company's
-- host before that company uses it (T-75).
CREATE TABLE tenant_hosts (
    host      text PRIMARY KEY CHECK (host <> '' AND host = lower(host)),
    tenant_id text NOT NULL REFERENCES tenants (id),
    UNIQUE (host, tenant_id) -- for the reference from routes
);

-- FORCE hides the routes even from their owner, which runs this. Without this
-- pair of statements the copy would silently find nothing.
ALTER TABLE routes NO FORCE ROW LEVEL SECURITY;
INSERT INTO tenant_hosts (host, tenant_id) SELECT DISTINCT host, tenant_id FROM routes;
ALTER TABLE routes
    ADD COLUMN health_path text NOT NULL DEFAULT '',
    ADD CONSTRAINT routes_host_assigned FOREIGN KEY (host, tenant_id) REFERENCES tenant_hosts (host, tenant_id);
ALTER TABLE routes FORCE ROW LEVEL SECURITY;

ALTER TABLE webhook_endpoints
    DROP CONSTRAINT webhook_endpoints_disabled_reason_check,
    ADD CONSTRAINT webhook_endpoints_disabled_reason_check
        CHECK (disabled_reason IN ('by_owner', 'gone', 'failing', 'by_operator', 'by_company'));

-- The console lists deliveries of all clients, and counts attempts over time.
CREATE INDEX ON webhook_deliveries (tenant_id, created_at DESC, id DESC);
CREATE INDEX ON webhook_attempts (tenant_id, started_at);

CREATE TABLE console_users (
    tenant_id  text        NOT NULL REFERENCES tenants (id),
    id         text        NOT NULL CHECK (id ~ '^usr_[a-z2-7]{26}$'),
    issuer     text        NOT NULL CHECK (issuer <> ''),
    -- The provider's user ID, stored at the first sign-in and final (T-69).
    subject    text        CHECK (subject <> ''),
    -- No colon, so that no address looks like the audit log's "operator:<name>".
    email      text        NOT NULL CHECK (email LIKE '_%@_%' AND email = lower(email) AND email !~ '[[:space:]:]'),
    role       text        NOT NULL CHECK (role IN ('admin', 'viewer')),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    -- One person belongs to one tenant.
    UNIQUE (issuer, email),
    UNIQUE (issuer, subject),
    UNIQUE (tenant_id, email)
);

-- Only the hash of the session ID, so a stolen database opens no session (T-73).
CREATE TABLE console_sessions (
    hash         bytea       PRIMARY KEY CHECK (octet_length(hash) = 32),
    tenant_id    text        NOT NULL,
    user_id      text        NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, user_id) REFERENCES console_users (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON console_sessions (tenant_id, user_id);

CREATE TABLE audit_log (
    id         bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id  text        NOT NULL REFERENCES tenants (id),
    at         timestamptz NOT NULL DEFAULT now(),
    actor      text        NOT NULL CHECK (actor <> ''),
    action     text        NOT NULL CHECK (action <> ''),
    target     text        NOT NULL,
    details    jsonb       NOT NULL CHECK (jsonb_typeof(details) = 'object'),
    request_id text        NOT NULL -- empty for gatewayctl
);
CREATE INDEX ON audit_log (tenant_id, id DESC);

CREATE TABLE traffic_minutes (
    tenant_id text        NOT NULL REFERENCES tenants (id),
    route_id  text        NOT NULL, -- no reference: counts outlive their route
    minute    timestamptz NOT NULL,
    requests  bigint      NOT NULL,
    errors    bigint      NOT NULL,
    refused   bigint      NOT NULL,
    limited   bigint      NOT NULL,
    latency   bigint[]    NOT NULL CHECK (cardinality(latency) = 15), -- one for each of traffic.BoundsMS, and one more
    PRIMARY KEY (tenant_id, minute, route_id)
);
CREATE INDEX ON traffic_minutes (minute); -- for deleting old counts

ALTER TABLE tenant_hosts     ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_hosts     FORCE  ROW LEVEL SECURITY;
ALTER TABLE console_users    ENABLE ROW LEVEL SECURITY;
ALTER TABLE console_users    FORCE  ROW LEVEL SECURITY;
ALTER TABLE console_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE console_sessions FORCE  ROW LEVEL SECURITY;
ALTER TABLE audit_log        ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log        FORCE  ROW LEVEL SECURITY;
ALTER TABLE traffic_minutes  ENABLE ROW LEVEL SECURITY;
ALTER TABLE traffic_minutes  FORCE  ROW LEVEL SECURITY;

-- The console sees one tenant at a time.
CREATE POLICY one_tenant_console ON tenant_hosts       FOR SELECT TO gateway_console USING (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY one_tenant_console ON console_users      FOR SELECT TO gateway_console USING (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY one_tenant_console ON console_sessions   TO gateway_console USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY one_tenant_console ON traffic_minutes    FOR SELECT TO gateway_console USING (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY one_tenant_console ON routes             TO gateway_console USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY one_tenant_console ON clients            TO gateway_console USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY one_tenant_console ON api_keys           TO gateway_console USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY one_tenant_console ON webhook_endpoints  TO gateway_console USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY one_tenant_console ON webhook_events     FOR SELECT TO gateway_console USING (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY one_tenant_console ON webhook_deliveries TO gateway_console USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY one_tenant_console ON webhook_attempts   FOR SELECT TO gateway_console USING (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY audit_read  ON audit_log FOR SELECT TO gateway_console USING (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY audit_write ON audit_log FOR INSERT TO gateway_console WITH CHECK (tenant_id = current_setting('app.tenant_id', true) AND actor NOT LIKE 'operator:%');

-- Before the tenant is known: one person, or one session. The subject can be set
-- once, never replaced.
CREATE POLICY signing_in ON console_users FOR SELECT TO gateway_console
    USING (issuer = current_setting('app.login_issuer', true) AND email = current_setting('app.login_email', true));
CREATE POLICY first_sign_in ON console_users FOR UPDATE TO gateway_console
    USING (issuer = current_setting('app.login_issuer', true) AND email = current_setting('app.login_email', true) AND subject IS NULL)
    WITH CHECK (issuer = current_setting('app.login_issuer', true) AND email = current_setting('app.login_email', true) AND subject IS NOT NULL);
CREATE POLICY read_this_session ON console_sessions FOR SELECT TO gateway_console USING (encode(hash, 'hex') = current_setting('app.session_hash', true));
CREATE POLICY use_this_session  ON console_sessions FOR UPDATE TO gateway_console USING (encode(hash, 'hex') = current_setting('app.session_hash', true));
CREATE POLICY end_this_session  ON console_sessions FOR DELETE TO gateway_console USING (encode(hash, 'hex') = current_setting('app.session_hash', true));

-- The operator's tool.
CREATE POLICY admin_all        ON tenant_hosts  TO gateway_admin USING (true) WITH CHECK (true); -- like routes: a host moves between tenants
CREATE POLICY one_tenant_admin ON console_users TO gateway_admin USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY audit_write_admin ON audit_log FOR INSERT TO gateway_admin WITH CHECK (tenant_id = current_setting('app.tenant_id', true) AND actor LIKE 'operator:_%');

CREATE POLICY one_tenant ON traffic_minutes TO gateway_app USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
-- The worker deletes old counts and cannot touch newer ones.
CREATE POLICY worker_old ON traffic_minutes TO gateway_worker USING (minute < now() - interval '30 days');

-- +goose StatementBegin
DO $$ BEGIN EXECUTE format('GRANT CONNECT ON DATABASE %I TO gateway_console', current_database()); END $$;
-- +goose StatementEnd
GRANT USAGE ON SCHEMA public TO gateway_console;
GRANT SELECT ON tenant_hosts, traffic_minutes TO gateway_console;
GRANT SELECT ON console_users TO gateway_console;
GRANT UPDATE (subject) ON console_users TO gateway_console;
GRANT SELECT, INSERT (hash, tenant_id, user_id), DELETE ON console_sessions TO gateway_console;
GRANT UPDATE (last_seen_at) ON console_sessions TO gateway_console;
-- Not id and at: an entry cannot be given another time or place.
GRANT SELECT, INSERT (tenant_id, actor, action, target, details, request_id) ON audit_log TO gateway_console;
GRANT SELECT, INSERT, DELETE ON routes TO gateway_console;
GRANT UPDATE (host, path_prefix, policy, scopes, rate_per_minute, rate_burst, redis_down, backend, health_path, max_body_bytes,
    connect_timeout_ns, first_byte_timeout_ns, response_idle_timeout_ns, total_timeout_ns) ON routes TO gateway_console;
GRANT SELECT, INSERT (tenant_id, id), UPDATE (disabled_at) ON clients TO gateway_console;
-- Never the hash of a key, once written.
GRANT SELECT (tenant_id, id, client_id, scopes, expires_at, revoked_at, created_at),
    INSERT (tenant_id, id, client_id, hash, scopes, expires_at, created_at), UPDATE (revoked_at) ON api_keys TO gateway_console;
-- Webhooks: no secrets at all, and of events never the body.
GRANT SELECT, DELETE, UPDATE (disabled_reason, failures, failing_since) ON webhook_endpoints TO gateway_console;
GRANT SELECT (tenant_id, id, client_id, type) ON webhook_events TO gateway_console;
GRANT SELECT, UPDATE (state, round_start, next_attempt_at, lease_until) ON webhook_deliveries TO gateway_console;
GRANT SELECT ON webhook_attempts TO gateway_console;

GRANT SELECT, INSERT, DELETE ON tenant_hosts TO gateway_admin;
GRANT SELECT (tenant_id, id, issuer, email, role), INSERT (tenant_id, id, issuer, email, role), UPDATE (role), DELETE ON console_users TO gateway_admin;
GRANT INSERT (tenant_id, actor, action, target, details, request_id) ON audit_log TO gateway_admin;

GRANT SELECT, INSERT, UPDATE (requests, errors, refused, limited, latency) ON traffic_minutes TO gateway_app;
GRANT SELECT (minute), DELETE ON traffic_minutes TO gateway_worker;
