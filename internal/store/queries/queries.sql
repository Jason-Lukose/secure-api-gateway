-- name: SetTenant :exec
-- Third argument true: the setting ends with the transaction (T-39).
SELECT set_config('app.tenant_id', @tenant_id::text, true);

-- name: LockApply :exec
-- Makes concurrent Apply calls run one after another, until commit.
SELECT pg_advisory_xact_lock(hashtext('gateway.apply'));

-- The three List queries read every tenant on purpose: the gateway needs them
-- all to route a request. See the policies in the migration.

-- name: LockRoutes :exec
-- Makes changes to one tenant's routes, in the console and by Apply, run one after
-- another, so that each is checked against the routes that are really there.
SELECT pg_advisory_xact_lock(hashtextextended('gateway.routes:' || @tenant_id::text, 0));

-- name: ListTenants :many
SELECT id FROM tenants ORDER BY id;

-- name: ListIssuers :many
SELECT * FROM issuers ORDER BY tenant_id;

-- name: ListRoutes :many
SELECT * FROM routes ORDER BY host, path_prefix;

-- name: TenantRoutes :many
SELECT * FROM routes WHERE tenant_id = $1 ORDER BY id;

-- name: TenantHosts :many
SELECT host FROM tenant_hosts WHERE tenant_id = $1 ORDER BY host;

-- name: DeleteHosts :exec
DELETE FROM tenant_hosts WHERE tenant_id = $1;

-- name: InsertHost :exec
INSERT INTO tenant_hosts (host, tenant_id) VALUES ($1, $2);

-- name: GetIssuer :one
SELECT * FROM issuers WHERE tenant_id = $1;

-- name: InsertTenant :execrows
INSERT INTO tenants (id) VALUES ($1) ON CONFLICT (id) DO NOTHING;

-- name: DeleteIssuer :exec
DELETE FROM issuers WHERE tenant_id = $1;

-- name: InsertIssuer :exec
INSERT INTO issuers (tenant_id, url, jwks_url, audience, algorithms, allow_plain_jwt_type)
VALUES ($1, $2, $3, $4, $5, $6);

-- name: DeleteRoutes :exec
DELETE FROM routes WHERE tenant_id = $1;

-- name: InsertRoute :exec
INSERT INTO routes (
    id, tenant_id, host, path_prefix, policy, scopes, rate_per_minute, rate_burst,
    redis_down, backend, max_body_bytes, connect_timeout_ns, first_byte_timeout_ns,
    response_idle_timeout_ns, total_timeout_ns, health_path
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16);

-- name: InsertClient :exec
INSERT INTO clients (tenant_id, id) VALUES ($1, $2);

-- name: InsertKey :exec
INSERT INTO api_keys (tenant_id, id, client_id, hash, scopes, expires_at, revoked_at, created_at)
VALUES (
    @tenant_id, @id, @client_id, @hash, @scopes, @expires_at, @revoked_at,
    COALESCE(sqlc.narg('created_at')::timestamptz, now())
);

-- name: GetKey :one
-- A key of a switched-off client is reported as revoked.
SELECT sqlc.embed(k), c.disabled_at
FROM api_keys k
JOIN clients c ON c.tenant_id = k.tenant_id AND c.id = k.client_id
WHERE k.tenant_id = $1 AND k.id = $2;

-- name: ListKeys :many
SELECT * FROM api_keys WHERE tenant_id = $1 ORDER BY created_at, id;

-- name: LockKey :one
SELECT client_id, scopes, expires_at, revoked_at FROM api_keys WHERE tenant_id = $1 AND id = $2
FOR NO KEY UPDATE;

-- name: RevokeKey :execrows
-- Revoking twice keeps the first time.
UPDATE api_keys SET revoked_at = COALESCE(revoked_at, now()) WHERE tenant_id = $1 AND id = $2;

-- name: InsertOperatorAudit :exec
-- operator is a bare name: only this query and the console's write actors.
INSERT INTO audit_log (tenant_id, actor, action, target, details, request_id)
VALUES (@tenant_id, 'operator:' || @operator::text, @action, @target, @details, '');

-- name: InsertUser :exec
INSERT INTO console_users (tenant_id, id, issuer, email, role) VALUES ($1, $2, $3, $4, $5);

-- name: DeleteUser :one
-- The sessions go with it.
DELETE FROM console_users WHERE tenant_id = $1 AND email = $2 RETURNING id, role;

-- name: LockUser :one
SELECT id, role FROM console_users WHERE tenant_id = $1 AND email = $2
FOR NO KEY UPDATE;

-- name: SetUserRole :exec
UPDATE console_users SET role = $3 WHERE tenant_id = $1 AND id = $2;

-- name: AddTraffic :exec
-- One tenant's rows. latencies holds every row's buckets, one row after another.
-- Rows of routes that are gone are dropped, and all of them if the tenant is gone.
-- The order keeps two gateways from locking the same rows in opposite order.
INSERT INTO traffic_minutes AS t (tenant_id, route_id, minute, requests, errors, refused, limited, latency)
SELECT @tenant_id::text, (@routes::text[])[n], (@minutes::timestamptz[])[n],
       (@requests::bigint[])[n], (@errors::bigint[])[n], (@refused::bigint[])[n], (@limited::bigint[])[n],
       (@latencies::bigint[])[(n - 1) * @buckets::int + 1 : n * @buckets::int]
FROM generate_subscripts(@routes::text[], 1) AS n
WHERE EXISTS (SELECT 1 FROM tenants WHERE id = @tenant_id::text)
  AND ((@routes::text[])[n] = '_gateway'
       OR EXISTS (SELECT 1 FROM routes WHERE routes.id = (@routes::text[])[n] AND routes.tenant_id = @tenant_id::text))
ORDER BY 3, 2
ON CONFLICT (tenant_id, minute, route_id) DO UPDATE SET
    requests = t.requests + EXCLUDED.requests,
    errors   = t.errors   + EXCLUDED.errors,
    refused  = t.refused  + EXCLUDED.refused,
    limited  = t.limited  + EXCLUDED.limited,
    latency  = ARRAY(SELECT t.latency[b] + EXCLUDED.latency[b] FROM generate_subscripts(t.latency, 1) AS b ORDER BY b);

-- name: PurgeTraffic :execrows
-- The oldest hour, so that a backlog cannot exceed the statement timeout.
DELETE FROM traffic_minutes
WHERE minute < statement_timestamp() - make_interval(secs => @keep_seconds::float8)
  AND minute < (SELECT min(minute) FROM traffic_minutes) + interval '1 hour';
