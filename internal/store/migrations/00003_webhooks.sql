-- Webhooks (S-17 to S-21). A partner's client owns endpoints. The tenant's backend
-- publishes an event for one client, which makes one delivery for each endpoint.

-- +goose Up
-- Set while the operator has switched the client off: its keys are refused, it
-- gets no events, and it cannot turn its endpoints on.
ALTER TABLE clients ADD COLUMN disabled_at timestamptz;

CREATE TABLE webhook_endpoints (
    tenant_id       text        NOT NULL,
    id              text        NOT NULL CHECK (id ~ '^we_[a-z2-7]{26}$'),
    client_id       text        NOT NULL,
    url             text        NOT NULL CHECK (length(url) BETWEEN 1 AND 2048),
    event_types     text[]      NOT NULL CHECK (array_position(event_types, NULL) IS NULL), -- empty: all
    -- NULL while the endpoint is on.
    disabled_reason text        CHECK (disabled_reason IN ('by_owner', 'gone', 'failing', 'by_operator')),
    failures        integer     NOT NULL DEFAULT 0, -- failed attempts since the last success
    failing_since   timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, client_id, id),
    FOREIGN KEY (tenant_id, client_id) REFERENCES clients (tenant_id, id)
);

-- Signing needs the secret itself, so unlike an API key it cannot be a hash. It is
-- sealed with a key that never enters the database (T-54).
CREATE TABLE webhook_secrets (
    tenant_id   text        NOT NULL,
    endpoint_id text        NOT NULL,
    id          text        NOT NULL CHECK (id ~ '^ws_[a-z2-7]{26}$'),
    sealed      bytea       NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz, -- NULL for the newest secret
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, endpoint_id) REFERENCES webhook_endpoints (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON webhook_secrets (tenant_id, endpoint_id);

CREATE TABLE webhook_events (
    tenant_id       text        NOT NULL,
    id              text        NOT NULL CHECK (id ~ '^evt_[a-z2-7]{26}$'),
    client_id       text        NOT NULL, -- who receives it
    publisher_id    text        NOT NULL, -- who sent it
    type            text        NOT NULL,
    body            bytea       NOT NULL, -- the exact bytes that are signed and sent, every time
    idempotency_key text        NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 255),
    request_hash    bytea       NOT NULL CHECK (octet_length(request_hash) = 32),
    created_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, client_id, id),
    UNIQUE (tenant_id, publisher_id, idempotency_key),
    FOREIGN KEY (tenant_id, client_id) REFERENCES clients (tenant_id, id),
    FOREIGN KEY (tenant_id, publisher_id) REFERENCES clients (tenant_id, id)
);
CREATE INDEX ON webhook_events (created_at); -- for deleting old events

CREATE TABLE webhook_deliveries (
    tenant_id       text        NOT NULL,
    id              text        NOT NULL CHECK (id ~ '^dlv_[a-z2-7]{26}$'),
    client_id       text        NOT NULL,
    event_id        text        NOT NULL,
    endpoint_id     text        NOT NULL,
    state           text        NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'succeeded', 'failed')),
    attempts        integer     NOT NULL DEFAULT 0, -- all attempts ever; also the number of the latest one
    round_start     integer     NOT NULL DEFAULT 0, -- attempts made before the latest replay
    next_attempt_at timestamptz DEFAULT now(),
    -- Set while an attempt runs, equal to next_attempt_at. A crashed worker's
    -- delivery therefore becomes due again by itself. Disabling an endpoint keeps
    -- it on the failed delivery: the request is still running and counts against
    -- the caps until its result arrives or the lease runs out.
    lease_until     timestamptz,
    claimed_at      timestamptz, -- when the latest attempt was claimed
    created_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    -- client_id is in both references, so an event can never go to an endpoint
    -- that belongs to another partner.
    FOREIGN KEY (tenant_id, client_id, event_id) REFERENCES webhook_events (tenant_id, client_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, client_id, endpoint_id) REFERENCES webhook_endpoints (tenant_id, client_id, id) ON DELETE CASCADE,
    CONSTRAINT webhook_deliveries_pending_is_due CHECK ((state = 'pending') = (next_attempt_at IS NOT NULL))
);
CREATE INDEX ON webhook_deliveries (tenant_id, endpoint_id, next_attempt_at) WHERE state = 'pending';
CREATE INDEX ON webhook_deliveries (tenant_id, client_id, created_at DESC, id DESC);
CREATE INDEX ON webhook_deliveries (tenant_id, client_id, event_id);
CREATE INDEX ON webhook_deliveries (tenant_id, endpoint_id) WHERE lease_until IS NOT NULL; -- running attempts
-- When an endpoint last had a turn: claiming takes the one that waited longest.
CREATE INDEX ON webhook_deliveries (tenant_id, endpoint_id, claimed_at DESC) WHERE claimed_at IS NOT NULL;

-- The row is written before the request is sent, so an attempt is on record even if
-- the worker dies during it. duration_ms is NULL until the result is known.
CREATE TABLE webhook_attempts (
    tenant_id   text        NOT NULL,
    delivery_id text        NOT NULL,
    number      integer     NOT NULL CHECK (number > 0),
    replay      boolean     NOT NULL,
    started_at  timestamptz NOT NULL DEFAULT now(),
    duration_ms integer,
    status_code integer,
    error       text, -- a fixed code, never text from the receiver
    PRIMARY KEY (tenant_id, delivery_id, number),
    FOREIGN KEY (tenant_id, delivery_id) REFERENCES webhook_deliveries (tenant_id, id) ON DELETE CASCADE
);

ALTER TABLE webhook_endpoints  ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhook_endpoints  FORCE  ROW LEVEL SECURITY;
ALTER TABLE webhook_secrets    ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhook_secrets    FORCE  ROW LEVEL SECURITY;
ALTER TABLE webhook_events     ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhook_events     FORCE  ROW LEVEL SECURITY;
ALTER TABLE webhook_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhook_deliveries FORCE  ROW LEVEL SECURITY;
ALTER TABLE webhook_attempts   ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhook_attempts   FORCE  ROW LEVEL SECURITY;

-- The gateway sees one tenant at a time. Queries also filter by client.
CREATE POLICY one_tenant ON webhook_endpoints  TO gateway_app USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY one_tenant ON webhook_secrets    TO gateway_app USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY one_tenant ON webhook_events     TO gateway_app USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY one_tenant ON webhook_deliveries TO gateway_app USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY one_tenant ON webhook_attempts   TO gateway_app USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
-- The operator's tool turns a client's endpoints off, one tenant at a time.
CREATE POLICY one_tenant_admin ON webhook_endpoints  TO gateway_admin USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY one_tenant_admin ON webhook_deliveries TO gateway_admin USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
-- Publishing checks that the receiving client exists.
CREATE POLICY one_tenant_app ON clients FOR SELECT TO gateway_app USING (tenant_id = current_setting('app.tenant_id', true));

-- The delivery worker serves every tenant, so it has its own role. It cannot read
-- API keys or routes, or create events and endpoints.
CREATE POLICY worker_all ON webhook_endpoints  TO gateway_worker USING (true) WITH CHECK (true);
CREATE POLICY worker_all ON webhook_secrets    TO gateway_worker USING (true) WITH CHECK (true);
CREATE POLICY worker_all ON webhook_events     TO gateway_worker USING (true) WITH CHECK (true);
CREATE POLICY worker_all ON webhook_deliveries TO gateway_worker USING (true) WITH CHECK (true);
CREATE POLICY worker_all ON webhook_attempts   TO gateway_worker USING (true) WITH CHECK (true);

GRANT SELECT ON clients TO gateway_app;
GRANT SELECT, INSERT, DELETE ON webhook_endpoints TO gateway_app;
GRANT UPDATE (disabled_reason, failures, failing_since) ON webhook_endpoints TO gateway_app;
GRANT SELECT (tenant_id, endpoint_id, id, created_at, expires_at), INSERT ON webhook_secrets TO gateway_app; -- it can write a secret, never read one back
GRANT UPDATE (expires_at) ON webhook_secrets TO gateway_app;
GRANT SELECT, INSERT ON webhook_events, webhook_deliveries TO gateway_app;
GRANT UPDATE (state, round_start, next_attempt_at, lease_until) ON webhook_deliveries TO gateway_app;
GRANT SELECT ON webhook_attempts TO gateway_app;

-- +goose StatementBegin
DO $$ BEGIN EXECUTE format('GRANT CONNECT ON DATABASE %I TO gateway_worker', current_database()); END $$;
-- +goose StatementEnd
GRANT USAGE ON SCHEMA public TO gateway_worker;
GRANT SELECT ON webhook_endpoints, webhook_secrets, webhook_events, webhook_deliveries, webhook_attempts TO gateway_worker;
GRANT UPDATE (disabled_reason, failures, failing_since) ON webhook_endpoints TO gateway_worker;
GRANT UPDATE (state, attempts, next_attempt_at, lease_until, claimed_at) ON webhook_deliveries TO gateway_worker;
GRANT INSERT ON webhook_attempts TO gateway_worker;
GRANT UPDATE (duration_ms, status_code, error) ON webhook_attempts TO gateway_worker;
GRANT DELETE ON webhook_events, webhook_secrets TO gateway_worker; -- old ones

-- Switching a client off. It reads only what it needs to find the rows, never a
-- URL, a body, or a secret.
GRANT UPDATE (disabled_at) ON clients TO gateway_admin;
GRANT SELECT (tenant_id, id, client_id, disabled_reason), UPDATE (disabled_reason) ON webhook_endpoints TO gateway_admin;
GRANT SELECT (tenant_id, id, endpoint_id, state), UPDATE (state, next_attempt_at) ON webhook_deliveries TO gateway_admin;
