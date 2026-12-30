-- Queries of the console (gateway_console). Everything after sign-in filters by
-- tenant.

-- name: SetLogin :exec
SELECT set_config('app.login_issuer', @issuer::text, true), set_config('app.login_email', @email::text, true);

-- name: SetSession :exec
SELECT set_config('app.session_hash', encode(@hash::bytea, 'hex'), true);

-- name: FixSubject :exec
-- Of two first sign-ins at once, the second waits here and then changes nothing.
UPDATE console_users SET subject = @subject::text WHERE issuer = @issuer AND email = @email AND subject IS NULL;

-- name: FindLogin :one
SELECT tenant_id, id, email, role FROM console_users
WHERE issuer = @issuer AND email = @email AND subject = @subject::text;

-- name: PurgeSessions :exec
DELETE FROM console_sessions
WHERE tenant_id = @tenant_id AND user_id = @user_id
  AND (created_at <= statement_timestamp() - make_interval(secs => @max_seconds::float8)
       OR last_seen_at <= statement_timestamp() - make_interval(secs => @idle_seconds::float8));

-- name: InsertSession :exec
INSERT INTO console_sessions (hash, tenant_id, user_id) VALUES (@hash, @tenant_id, @user_id);

-- name: LiveSession :one
SELECT tenant_id, user_id FROM console_sessions
WHERE hash = @hash
  AND created_at > statement_timestamp() - make_interval(secs => @max_seconds::float8)
  AND last_seen_at > statement_timestamp() - make_interval(secs => @idle_seconds::float8);

-- name: TouchSession :exec
-- Writes at most once a minute, so a session ends after 29 to 30 idle minutes.
UPDATE console_sessions SET last_seen_at = statement_timestamp()
WHERE hash = @hash AND last_seen_at < statement_timestamp() - interval '1 minute';

-- name: DeleteSession :exec
DELETE FROM console_sessions WHERE hash = @hash;

-- name: GetUser :one
SELECT id, email, role FROM console_users WHERE tenant_id = @tenant_id AND id = @id;

-- name: ListUsers :many
SELECT id, email, role, (subject IS NOT NULL)::boolean AS signed_in, created_at
FROM console_users WHERE tenant_id = @tenant_id ORDER BY email;

-- name: IsAdmin :one
SELECT EXISTS (SELECT 1 FROM console_users WHERE tenant_id = @tenant_id AND id = @id AND role = 'admin');

-- name: InsertConsoleAudit :execrows
-- The last statement of every change. It looks at the role once more, because the
-- change may have waited for a lock, and takes the actor from the user's own row.
INSERT INTO audit_log (tenant_id, actor, action, target, details, request_id)
SELECT u.tenant_id, u.email, @action, @target, @details, @request_id
FROM console_users u
WHERE u.tenant_id = @tenant_id AND u.id = @user_id AND u.role = 'admin';

-- name: ListAudit :many
SELECT id, at, actor, action, target, details, request_id FROM audit_log
WHERE tenant_id = @tenant_id AND (@before::bigint = 0 OR id < @before::bigint)
ORDER BY id DESC
LIMIT @max_rows;

-- name: UpdateRoute :execrows
UPDATE routes SET host = @host, path_prefix = @path_prefix, policy = @policy, scopes = @scopes,
    rate_per_minute = @rate_per_minute, rate_burst = @rate_burst, redis_down = @redis_down,
    backend = @backend, health_path = @health_path, max_body_bytes = @max_body_bytes,
    connect_timeout_ns = @connect_timeout_ns, first_byte_timeout_ns = @first_byte_timeout_ns,
    response_idle_timeout_ns = @response_idle_timeout_ns, total_timeout_ns = @total_timeout_ns
WHERE tenant_id = @tenant_id AND id = @id;

-- name: DeleteRoute :exec
DELETE FROM routes WHERE tenant_id = @tenant_id AND id = @id;

-- name: ListClients :many
SELECT id, created_at, disabled_at FROM clients WHERE tenant_id = @tenant_id ORDER BY id;

-- name: GetClient :one
SELECT id, created_at, disabled_at FROM clients WHERE tenant_id = @tenant_id AND id = @id;

-- name: ListKeysWithoutHash :many
-- The console may not read hashes.
SELECT id, client_id, scopes, expires_at, revoked_at, created_at
FROM api_keys WHERE tenant_id = @tenant_id ORDER BY created_at, id;

-- name: InsertNewKey :exec
INSERT INTO api_keys (tenant_id, id, client_id, hash, scopes, expires_at, created_at)
VALUES (@tenant_id, @id, @client_id, @hash, @scopes, @expires_at, COALESCE(sqlc.narg('created_at')::timestamptz, now()));

-- name: EndpointClient :one
SELECT client_id FROM webhook_endpoints WHERE tenant_id = @tenant_id AND id = @id;

-- name: DeliveryClient :one
SELECT client_id FROM webhook_deliveries WHERE tenant_id = @tenant_id AND id = @id;

-- name: ListTenantEndpoints :many
SELECT * FROM webhook_endpoints
WHERE tenant_id = @tenant_id
  AND (created_at, id) < (COALESCE(sqlc.narg('after_at')::timestamptz, 'infinity'), @after_id::text)
ORDER BY created_at DESC, id DESC
LIMIT @max_rows;

-- name: DisableEndpointByCompany :exec
-- Replaces any other reason. The partner could undo that one.
UPDATE webhook_endpoints SET disabled_reason = 'by_company' WHERE tenant_id = @tenant_id AND id = @id;

-- name: ListTenantDeliveries :many
SELECT sqlc.embed(d), e.type AS event_type
FROM webhook_deliveries d
JOIN webhook_events e ON e.tenant_id = d.tenant_id AND e.client_id = d.client_id AND e.id = d.event_id
WHERE d.tenant_id = @tenant_id
  AND (@endpoint_id::text = '' OR d.endpoint_id = @endpoint_id)
  AND (@event_id::text = '' OR d.event_id = @event_id)
  AND (@state::text = '' OR d.state = @state)
  AND (d.created_at, d.id) < (COALESCE(sqlc.narg('after_at')::timestamptz, 'infinity'), @after_id::text)
ORDER BY d.created_at DESC, d.id DESC
LIMIT @max_rows;

-- name: SumTraffic :many
-- One row for each step that has any requests, counted from from_at.
SELECT floor(extract(epoch FROM minute - @from_at::timestamptz) / @step_seconds::float8)::int AS step,
       sum(requests)::bigint AS requests, sum(errors)::bigint AS errors,
       sum(refused)::bigint AS refused, sum(limited)::bigint AS limited,
       ARRAY[sum(latency[1]), sum(latency[2]), sum(latency[3]), sum(latency[4]), sum(latency[5]),
             sum(latency[6]), sum(latency[7]), sum(latency[8]), sum(latency[9]), sum(latency[10]),
             sum(latency[11]), sum(latency[12]), sum(latency[13]), sum(latency[14]), sum(latency[15])]::bigint[] AS latency
FROM traffic_minutes
WHERE tenant_id = @tenant_id AND (@route_id::text = '' OR route_id = @route_id)
  AND minute >= @from_at::timestamptz AND minute < @to_at::timestamptz
GROUP BY 1;

-- name: CountAttempts :many
-- Finished attempts, by the time they started.
SELECT floor(extract(epoch FROM started_at - @from_at::timestamptz) / @step_seconds::float8)::int AS step,
       count(*) FILTER (WHERE error IS NULL) AS succeeded, count(*) FILTER (WHERE error IS NOT NULL) AS failed
FROM webhook_attempts
WHERE tenant_id = @tenant_id AND duration_ms IS NOT NULL
  AND started_at >= @from_at::timestamptz AND started_at < @to_at::timestamptz
GROUP BY 1;
