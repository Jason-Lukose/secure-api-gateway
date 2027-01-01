-- Lock order, to avoid deadlocks: the client's advisory lock, then endpoint rows
-- (several in ID order), then deliveries, then their attempts. Claim and the
-- batches that fail deliveries never wait for a row (SKIP LOCKED).
-- Deleting is the exception: removing an endpoint and purging events cascade to
-- the same deliveries from opposite ends, so an advisory lock keeps those two
-- apart (LockPurge, ShareWithPurge).
--
-- The API's queries (gateway_app) filter by tenant and client. The worker's
-- (gateway_worker) serve every tenant. The console finds a row's client first and
-- then uses the API's queries.

-- name: LockClient :exec
-- Exclusive: creating endpoints (so that their count holds) and switching the
-- client off or on. The gateway may not lock rows of clients, so these are
-- advisory locks, held until commit.
SELECT pg_advisory_xact_lock(hashtextextended('webhook.client:' || @tenant_id::text || ':' || @client_id::text, 0));

-- name: ShareClient :exec
-- Shared: publish, enable, and replay, which must not overlap a switch-off.
SELECT pg_advisory_xact_lock_shared(hashtextextended('webhook.client:' || @tenant_id::text || ':' || @client_id::text, 0));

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

-- name: LockPurge :exec
SELECT pg_advisory_xact_lock(hashtext('webhook.purge'));

-- name: ShareWithPurge :exec
-- Deletes of endpoints run side by side, never beside a purge batch.
SELECT pg_advisory_xact_lock_shared(hashtext('webhook.purge'));

-- name: DeleteEndpoint :execrows
DELETE FROM webhook_endpoints WHERE tenant_id = @tenant_id AND client_id = @client_id AND id = @id;

-- name: EnableEndpoint :exec
UPDATE webhook_endpoints SET disabled_reason = NULL, failures = 0, failing_since = NULL
WHERE tenant_id = @tenant_id AND client_id = @client_id AND id = @id;

-- name: DisableEndpoint :exec
-- The first reason stays.
UPDATE webhook_endpoints SET disabled_reason = COALESCE(disabled_reason, @reason::text)
WHERE tenant_id = @tenant_id AND client_id = @client_id AND id = @id;

-- name: FailPendingBatch :execrows
-- One batch of a disabled endpoint's deliveries, so that no backlog is too big to
-- disable. Claim fails the rest. lease_until stays, so that requests still
-- running keep counting against the caps.
UPDATE webhook_deliveries SET state = 'failed', next_attempt_at = NULL
WHERE (tenant_id, id) IN (
    SELECT p.tenant_id, p.id FROM webhook_deliveries p
    WHERE p.tenant_id = @tenant_id AND p.endpoint_id = @endpoint_id AND p.state = 'pending'
    LIMIT @batch::int
    FOR UPDATE SKIP LOCKED
);

-- name: HasPending :one
SELECT EXISTS (SELECT 1 FROM webhook_deliveries
    WHERE tenant_id = @tenant_id AND endpoint_id = @endpoint_id AND state = 'pending');

-- name: LockDisabledBacklogs :many
-- The lock keeps an enable out until the batch below is committed.
SELECT e.tenant_id, e.id FROM webhook_endpoints e
WHERE e.disabled_reason IS NOT NULL
  AND EXISTS (SELECT 1 FROM webhook_deliveries p
      WHERE p.tenant_id = e.tenant_id AND p.endpoint_id = e.id AND p.state = 'pending')
FOR SHARE OF e SKIP LOCKED;

-- name: ClientActive :one
-- False for an unknown client and for one that is switched off.
SELECT EXISTS (SELECT 1 FROM clients WHERE tenant_id = @tenant_id AND id = @id AND disabled_at IS NULL);

-- name: SetClientDisabled :execrows
-- Disabling again keeps the first time.
UPDATE clients SET disabled_at = CASE WHEN @disabled::boolean THEN COALESCE(disabled_at, now()) END
WHERE tenant_id = @tenant_id AND id = @id;

-- name: LockClientEndpointRows :many
SELECT id FROM webhook_endpoints WHERE tenant_id = @tenant_id AND client_id = @client_id
ORDER BY id
FOR NO KEY UPDATE;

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
-- The client filter cannot be tested through the store: GetDelivery has already
-- refused another client's delivery. It stays as a second guard.
SELECT a.number, a.replay, a.started_at, a.duration_ms, a.status_code, a.error
FROM webhook_attempts a
JOIN webhook_deliveries d ON d.tenant_id = a.tenant_id AND d.id = a.delivery_id
WHERE a.tenant_id = @tenant_id AND d.client_id = @client_id AND a.delivery_id = @delivery_id
ORDER BY a.number;

-- name: LockClaim :exec
-- One worker claims at a time, so that each sees the others' leases and the caps
-- hold across workers.
SELECT pg_advisory_xact_lock(hashtext('webhook.claim'));

-- name: FailExhausted :exec
-- A lease that ran out on the last try: the worker died, and there is no try
-- left. No attempt is added and the endpoint is not blamed. Such rows still have
-- a lease, so the small index of leases finds them.
UPDATE webhook_deliveries SET state = 'failed', next_attempt_at = NULL, lease_until = NULL
WHERE (tenant_id, id) IN (
    SELECT p.tenant_id, p.id FROM webhook_deliveries p
    WHERE p.lease_until <= statement_timestamp() AND p.state = 'pending'
      AND p.attempts - p.round_start >= @max_tries::int
    FOR UPDATE SKIP LOCKED
);

-- name: ClaimDue :many
-- statement_timestamp, not now(): the transaction may have waited for the lock.
-- Each endpoint gives at most per_endpoint rows by index, however many are pending.
-- A slot is a row's place counting the attempts already running; taking the lowest
-- slots first shares the work between tenants and endpoints. Among equal slots the
-- endpoint claimed longest ago goes first, so old backlogs cannot keep the turns.
-- Endpoints that are failing now share at most half of a tenant's slots; rows
-- refused for that are dropped before tenant slots are numbered.
WITH running AS (
    SELECT tenant_id, endpoint_id, count(*) AS n
    FROM webhook_deliveries
    WHERE lease_until > statement_timestamp()
    GROUP BY tenant_id, endpoint_id
), tenant_running AS (
    SELECT tenant_id, sum(n) AS n FROM running GROUP BY tenant_id
), failing_running AS (
    SELECT r.tenant_id, sum(r.n) AS n
    FROM running r
    JOIN webhook_endpoints f ON f.tenant_id = r.tenant_id AND f.id = r.endpoint_id
    WHERE f.failures > 0
    GROUP BY r.tenant_id
), candidates AS (
    SELECT e.tenant_id, due.id, due.next_attempt_at, e.failures > 0 AS failing, last.claimed_at AS last_claimed,
           COALESCE(r.n, 0) + row_number() OVER (PARTITION BY e.tenant_id, e.id ORDER BY due.next_attempt_at, due.id) AS endpoint_slot
    FROM webhook_endpoints e
    LEFT JOIN running r ON r.tenant_id = e.tenant_id AND r.endpoint_id = e.id
    CROSS JOIN LATERAL (
        SELECT p.id, p.next_attempt_at
        FROM webhook_deliveries p
        WHERE p.tenant_id = e.tenant_id AND p.endpoint_id = e.id
          AND p.state = 'pending' AND p.next_attempt_at <= statement_timestamp()
          AND p.attempts - p.round_start < @max_tries::int
        ORDER BY p.next_attempt_at
        LIMIT @per_endpoint::int
    ) due
    LEFT JOIN LATERAL (
        SELECT h.claimed_at
        FROM webhook_deliveries h
        WHERE h.tenant_id = e.tenant_id AND h.endpoint_id = e.id AND h.claimed_at IS NOT NULL
        ORDER BY h.claimed_at DESC
        LIMIT 1
    ) last ON true
    WHERE e.disabled_reason IS NULL
), shared AS (
    SELECT c.*,
           row_number() OVER (PARTITION BY c.tenant_id, c.failing ORDER BY c.endpoint_slot, c.last_claimed NULLS FIRST, c.next_attempt_at, c.id) AS kind_place
    FROM candidates c
    WHERE c.endpoint_slot <= @per_endpoint::int
), ranked AS (
    SELECT s.tenant_id, s.id, s.next_attempt_at, s.endpoint_slot, s.last_claimed,
           COALESCE(t.n, 0) + row_number() OVER (PARTITION BY s.tenant_id ORDER BY s.endpoint_slot, s.last_claimed NULLS FIRST, s.next_attempt_at, s.id) AS tenant_slot
    FROM shared s
    LEFT JOIN tenant_running t ON t.tenant_id = s.tenant_id
    LEFT JOIN failing_running f ON f.tenant_id = s.tenant_id
    WHERE NOT s.failing OR COALESCE(f.n, 0) + s.kind_place <= (@per_tenant::int + 1) / 2
), chosen AS (
    SELECT tenant_id, id FROM ranked
    WHERE tenant_slot <= @per_tenant::int
    ORDER BY tenant_slot, endpoint_slot, last_claimed NULLS FIRST, next_attempt_at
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
        next_attempt_at = statement_timestamp() + make_interval(secs => @lease_seconds::float8),
        claimed_at = statement_timestamp()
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
-- Only the latest attempt of a delivery that still holds its lease may change it:
-- a later claim raises attempts, and a replay clears the lease. A delivery that a
-- disable failed while the request ran can still succeed, but nothing else.
-- A retry is refused when no try is left.
UPDATE webhook_deliveries
SET state = CASE WHEN @new_state::text = 'pending' AND attempts - round_start >= @max_tries::int
                 THEN 'failed' ELSE @new_state::text END,
    next_attempt_at = CASE WHEN @new_state::text = 'pending' AND attempts - round_start < @max_tries::int
                           THEN clock_timestamp() + make_interval(secs => @retry_seconds::float8) END,
    lease_until = NULL
WHERE tenant_id = @tenant_id AND id = @id AND endpoint_id = @endpoint_id
  AND attempts = @attempt AND lease_until IS NOT NULL
  AND (state = 'pending' OR (state = 'failed' AND @new_state::text = 'succeeded'));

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
