-- Lock order, to avoid deadlocks: the endpoint row, then its deliveries, then
-- their attempts. Claim takes no endpoint lock and never waits for a row
-- (SKIP LOCKED), so it cannot be part of a cycle.
--
-- The API's queries (gateway_app) filter by tenant and client. The worker's
-- (gateway_worker) serve every tenant.

-- name: LockClientEndpoints :exec
-- Makes concurrent creates for one client count one after another, until commit.
-- The gateway may not lock rows of clients, so this is an advisory lock.
SELECT pg_advisory_xact_lock(hashtextextended('webhook.endpoints:' || @tenant_id::text || ':' || @client_id::text, 0));

-- name: CountEndpoints :one
SELECT count(*) FROM webhook_endpoints WHERE tenant_id = @tenant_id AND client_id = @client_id;

-- name: InsertEndpoint :one
INSERT INTO webhook_endpoints (tenant_id, id, client_id, url, event_types)
VALUES (@tenant_id, @id, @client_id, @url, @event_types)
RETURNING *;

-- name: InsertSecret :exec
-- clock_timestamp, not now(): a rotation that waited for another must be newer.
INSERT INTO webhook_secrets (tenant_id, endpoint_id, id, sealed, created_at)
VALUES (@tenant_id, @endpoint_id, @id, @sealed, clock_timestamp());

-- name: GetEndpoint :one
SELECT * FROM webhook_endpoints WHERE tenant_id = @tenant_id AND client_id = @client_id AND id = @id;

-- name: LockEndpoint :one
SELECT * FROM webhook_endpoints WHERE tenant_id = @tenant_id AND client_id = @client_id AND id = @id
FOR NO KEY UPDATE;

-- name: ShareEndpoint :one
-- Holds off disabling and deleting until commit, but not other publishes.
SELECT disabled_reason FROM webhook_endpoints
WHERE tenant_id = @tenant_id AND client_id = @client_id AND id = @id
FOR SHARE;

-- name: ListEndpoints :many
SELECT * FROM webhook_endpoints
WHERE tenant_id = @tenant_id AND client_id = @client_id
  AND (created_at, id) < (COALESCE(sqlc.narg('after_at')::timestamptz, 'infinity'), @after_id::text)
ORDER BY created_at DESC, id DESC
LIMIT @max_rows;

-- name: ListActiveSecrets :many
-- Never select sealed here: gateway_app may not read it.
SELECT s.endpoint_id, s.id, s.created_at, s.expires_at
FROM webhook_secrets s
JOIN webhook_endpoints e ON e.tenant_id = s.tenant_id AND e.id = s.endpoint_id
WHERE s.tenant_id = @tenant_id AND e.client_id = @client_id AND s.endpoint_id = ANY(@endpoint_ids::text[])
  AND (s.expires_at IS NULL OR s.expires_at > statement_timestamp())
ORDER BY s.expires_at DESC NULLS FIRST, s.created_at DESC, s.id;

-- name: EndOldSecrets :exec
UPDATE webhook_secrets SET expires_at = clock_timestamp()
WHERE tenant_id = @tenant_id AND endpoint_id = @endpoint_id
  AND (expires_at IS NULL OR expires_at > clock_timestamp());

-- name: ExpireNewestSecret :exec
UPDATE webhook_secrets SET expires_at = @expires_at
WHERE tenant_id = @tenant_id AND endpoint_id = @endpoint_id AND expires_at IS NULL;

-- name: DeleteEndpoint :execrows
DELETE FROM webhook_endpoints WHERE tenant_id = @tenant_id AND client_id = @client_id AND id = @id;

-- name: EnableEndpoint :exec
UPDATE webhook_endpoints SET disabled_reason = NULL, failures = 0, failing_since = NULL
WHERE tenant_id = @tenant_id AND client_id = @client_id AND id = @id;

-- name: DisableEndpoint :exec
-- The first reason stays.
UPDATE webhook_endpoints SET disabled_reason = COALESCE(disabled_reason, @reason::text)
WHERE tenant_id = @tenant_id AND client_id = @client_id AND id = @id;

-- name: FailPendingDeliveries :exec
-- lease_until stays, so that requests still running keep counting against the caps.
UPDATE webhook_deliveries SET state = 'failed', next_attempt_at = NULL
WHERE tenant_id = @tenant_id AND endpoint_id = @endpoint_id AND state = 'pending';

-- name: ClientExists :one
SELECT EXISTS (SELECT 1 FROM clients WHERE tenant_id = @tenant_id AND id = @id);

-- name: InsertEvent :one
-- A concurrent insert with the same key makes this one wait, then return no row.
INSERT INTO webhook_events (tenant_id, id, client_id, publisher_id, type, body, idempotency_key, request_hash, created_at)
VALUES (@tenant_id, @id, @client_id, @publisher_id, @type, @body, @idempotency_key, @request_hash,
        COALESCE(sqlc.narg('created_at')::timestamptz, now()))
ON CONFLICT (tenant_id, publisher_id, idempotency_key) DO NOTHING
RETURNING *;

-- name: GetEventByKey :one
SELECT * FROM webhook_events
WHERE tenant_id = @tenant_id AND publisher_id = @publisher_id AND idempotency_key = @idempotency_key;

-- name: CountEventDeliveries :one
SELECT count(*) FROM webhook_deliveries
WHERE tenant_id = @tenant_id AND client_id = @client_id AND event_id = @event_id;

-- name: LockSubscribedEndpoints :many
-- FOR SHARE: a disable that is under way is waited for and then excluded, and a
-- later one waits for this publish and then fails its deliveries.
SELECT id FROM webhook_endpoints
WHERE tenant_id = @tenant_id AND client_id = @client_id AND disabled_reason IS NULL
  AND (cardinality(event_types) = 0 OR @type::text = ANY(event_types))
ORDER BY id
FOR SHARE;

-- name: InsertDelivery :exec
INSERT INTO webhook_deliveries (tenant_id, id, client_id, event_id, endpoint_id)
VALUES (@tenant_id, @id, @client_id, @event_id, @endpoint_id);

-- name: GetDelivery :one
SELECT sqlc.embed(d), e.type AS event_type
FROM webhook_deliveries d
JOIN webhook_events e ON e.tenant_id = d.tenant_id AND e.client_id = d.client_id AND e.id = d.event_id
WHERE d.tenant_id = @tenant_id AND d.client_id = @client_id AND d.id = @id;

-- name: LockDelivery :one
SELECT state, COALESCE(lease_until > clock_timestamp(), false)::boolean AS running
FROM webhook_deliveries WHERE tenant_id = @tenant_id AND client_id = @client_id AND id = @id
FOR NO KEY UPDATE;

-- name: ReplayDelivery :exec
UPDATE webhook_deliveries
SET state = 'pending', round_start = attempts, next_attempt_at = now(), lease_until = NULL
WHERE tenant_id = @tenant_id AND client_id = @client_id AND id = @id;

-- name: ListDeliveries :many
SELECT sqlc.embed(d), e.type AS event_type
FROM webhook_deliveries d
JOIN webhook_events e ON e.tenant_id = d.tenant_id AND e.client_id = d.client_id AND e.id = d.event_id
WHERE d.tenant_id = @tenant_id AND d.client_id = @client_id
  AND (@endpoint_id::text = '' OR d.endpoint_id = @endpoint_id)
  AND (@event_id::text = '' OR d.event_id = @event_id)
  AND (@state::text = '' OR d.state = @state)
  AND (d.created_at, d.id) < (COALESCE(sqlc.narg('after_at')::timestamptz, 'infinity'), @after_id::text)
ORDER BY d.created_at DESC, d.id DESC
LIMIT @max_rows;

-- name: ListAttempts :many
SELECT a.number, a.replay, a.started_at, a.duration_ms, a.status_code, a.error
FROM webhook_attempts a
JOIN webhook_deliveries d ON d.tenant_id = a.tenant_id AND d.id = a.delivery_id
WHERE a.tenant_id = @tenant_id AND d.client_id = @client_id AND a.delivery_id = @delivery_id
ORDER BY a.number;

-- name: LockClaim :exec
-- One worker claims at a time, so that each sees the others' leases and the caps
-- hold across workers.
SELECT pg_advisory_xact_lock(hashtext('webhook.claim'));

-- name: ClaimDue :many
-- statement_timestamp, not now(): the transaction may have waited for the lock.
-- Each endpoint gives at most per_endpoint rows by index, however many are pending.
-- A slot is a row's place counting the attempts already running; taking the lowest
-- slots first shares the work between tenants and endpoints.
WITH running AS (
    SELECT tenant_id, endpoint_id, count(*) AS n
    FROM webhook_deliveries
    WHERE lease_until > statement_timestamp()
    GROUP BY tenant_id, endpoint_id
), tenant_running AS (
    SELECT tenant_id, sum(n) AS n FROM running GROUP BY tenant_id
), candidates AS (
    SELECT e.tenant_id, due.id, due.next_attempt_at,
           COALESCE(r.n, 0) + row_number() OVER (PARTITION BY e.tenant_id, e.id ORDER BY due.next_attempt_at, due.id) AS endpoint_slot
    FROM webhook_endpoints e
    LEFT JOIN running r ON r.tenant_id = e.tenant_id AND r.endpoint_id = e.id
    CROSS JOIN LATERAL (
        SELECT p.id, p.next_attempt_at
        FROM webhook_deliveries p
        WHERE p.tenant_id = e.tenant_id AND p.endpoint_id = e.id
          AND p.state = 'pending' AND p.next_attempt_at <= statement_timestamp()
        ORDER BY p.next_attempt_at
        LIMIT @per_endpoint::int
    ) due
    WHERE e.disabled_reason IS NULL
), ranked AS (
    SELECT c.tenant_id, c.id, c.next_attempt_at, c.endpoint_slot,
           COALESCE(t.n, 0) + row_number() OVER (PARTITION BY c.tenant_id ORDER BY c.endpoint_slot, c.next_attempt_at, c.id) AS tenant_slot
    FROM candidates c
    LEFT JOIN tenant_running t ON t.tenant_id = c.tenant_id
    WHERE c.endpoint_slot <= @per_endpoint::int
), chosen AS (
    SELECT tenant_id, id FROM ranked
    WHERE tenant_slot <= @per_tenant::int
    ORDER BY tenant_slot, endpoint_slot, next_attempt_at
    LIMIT @max_jobs::int
), locked AS (
    SELECT d.tenant_id, d.id
    FROM webhook_deliveries d
    JOIN chosen c ON c.tenant_id = d.tenant_id AND c.id = d.id
    WHERE d.state = 'pending' AND d.next_attempt_at <= statement_timestamp()
    FOR UPDATE OF d SKIP LOCKED
), claimed AS (
    UPDATE webhook_deliveries d
    SET attempts = d.attempts + 1,
        lease_until = statement_timestamp() + make_interval(secs => @lease_seconds::float8),
        next_attempt_at = statement_timestamp() + make_interval(secs => @lease_seconds::float8)
    FROM locked l
    WHERE d.tenant_id = l.tenant_id AND d.id = l.id
    RETURNING d.tenant_id, d.id, d.client_id, d.endpoint_id, d.event_id, d.attempts, d.round_start
), logged AS (
    INSERT INTO webhook_attempts (tenant_id, delivery_id, number, replay, started_at)
    SELECT tenant_id, id, attempts, round_start > 0, statement_timestamp() FROM claimed
)
SELECT c.tenant_id, c.id, c.endpoint_id, c.event_id, c.attempts, c.round_start, e.url, ev.body
FROM claimed c
JOIN webhook_endpoints e ON e.tenant_id = c.tenant_id AND e.id = c.endpoint_id
JOIN webhook_events ev ON ev.tenant_id = c.tenant_id AND ev.id = c.event_id;

-- name: ListSigningSecrets :many
SELECT tenant_id, endpoint_id, id, sealed, created_at, expires_at
FROM webhook_secrets
-- The two lists may match more pairs than were claimed; the caller keys by pair.
WHERE tenant_id = ANY(@tenant_ids::text[]) AND endpoint_id = ANY(@endpoint_ids::text[])
  AND (expires_at IS NULL OR expires_at > statement_timestamp())
ORDER BY expires_at DESC NULLS FIRST, created_at DESC, id;

-- name: LockEndpointForResult :one
SELECT client_id, disabled_reason, failures, failing_since
FROM webhook_endpoints WHERE tenant_id = @tenant_id AND id = @id
FOR NO KEY UPDATE;

-- name: ApplyResult :execrows
-- Only the latest attempt of a pending delivery that still holds its lease may
-- change it: a later claim raises attempts, and a disable or replay changes
-- state or clears the lease.
UPDATE webhook_deliveries
SET state = @new_state::text,
    next_attempt_at = CASE WHEN @new_state::text = 'pending'
                           THEN clock_timestamp() + make_interval(secs => @retry_seconds::float8) END,
    lease_until = NULL
WHERE tenant_id = @tenant_id AND id = @id AND endpoint_id = @endpoint_id
  AND attempts = @attempt AND state = 'pending' AND lease_until IS NOT NULL;

-- name: ReleaseLease :exec
-- For an attempt whose delivery was failed while it ran.
UPDATE webhook_deliveries SET lease_until = NULL
WHERE tenant_id = @tenant_id AND id = @id AND endpoint_id = @endpoint_id
  AND attempts = @attempt AND state <> 'pending';

-- name: CompleteAttempt :exec
UPDATE webhook_attempts
SET duration_ms = @duration_ms::int, status_code = sqlc.narg('status_code')::int, error = sqlc.narg('error')::text
WHERE tenant_id = @tenant_id AND delivery_id = @delivery_id AND number = @number AND duration_ms IS NULL;

-- name: ResetFailures :exec
UPDATE webhook_endpoints SET failures = 0, failing_since = NULL
WHERE tenant_id = @tenant_id AND id = @id AND (failures <> 0 OR failing_since IS NOT NULL);

-- name: CountFailure :one
-- Turns the endpoint off if the receiver asked for it (reason) or has failed
-- often enough for long enough. The first reason stays.
UPDATE webhook_endpoints
SET failures = failures + 1,
    failing_since = COALESCE(failing_since, statement_timestamp()),
    disabled_reason = COALESCE(disabled_reason,
        sqlc.narg('reason')::text,
        CASE WHEN failures + 1 >= @min_failures::int
              AND COALESCE(failing_since, statement_timestamp())
                  <= statement_timestamp() - make_interval(secs => @disable_after_seconds::float8)
             THEN 'failing' END)
WHERE tenant_id = @tenant_id AND id = @id
RETURNING disabled_reason;

-- name: PurgeEvents :execrows
-- In batches, so that a backlog cannot exceed the statement timeout. Deliveries
-- and attempts go with their events.
DELETE FROM webhook_events
WHERE (tenant_id, id) IN (
    SELECT tenant_id, id FROM webhook_events
    WHERE created_at < statement_timestamp() - make_interval(secs => @keep_seconds::float8)
    ORDER BY created_at
    LIMIT @batch::int
);

-- name: PurgeSecrets :exec
DELETE FROM webhook_secrets WHERE expires_at < statement_timestamp() - interval '1 day';
