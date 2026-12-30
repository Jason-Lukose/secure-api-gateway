-- name: SetTenant :exec
-- Third argument true: the setting ends with the transaction (T-39).
SELECT set_config('app.tenant_id', @tenant_id::text, true);

-- name: LockApply :exec
-- Makes concurrent Apply calls run one after another, until commit.
SELECT pg_advisory_xact_lock(hashtext('gateway.apply'));

-- The three List queries read every tenant on purpose: the gateway needs them
-- all to route a request. See the policies in the migration.

-- name: ListTenants :many
SELECT id FROM tenants ORDER BY id;

-- name: ListIssuers :many
SELECT * FROM issuers ORDER BY tenant_id;

-- name: ListRoutes :many
SELECT * FROM routes ORDER BY host, path_prefix;

-- name: InsertTenant :exec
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
    response_idle_timeout_ns, total_timeout_ns
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15);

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

-- name: RevokeKey :execrows
-- Revoking twice keeps the first time.
UPDATE api_keys SET revoked_at = COALESCE(revoked_at, now()) WHERE tenant_id = $1 AND id = $2;
