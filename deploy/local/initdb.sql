-- Local development only. These passwords protect nothing: the port is on
-- loopback and the data is synthetic. Production roles come from Terraform.
--
-- gateway_owner  owns the tables and runs migrations
-- gateway_admin  used by gatewayctl to change tenants, routes, clients, and keys
-- gateway_app    used by the gateway; limited to one tenant at a time by row security
-- gateway_worker used by the webhook worker; reads webhooks of every tenant, nothing else
-- gateway_console used by the admin console; limited to one tenant at a time by row security
--
-- Safe to run again: `make up` runs it every time, so older databases get new roles.
SELECT format('CREATE ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOBYPASSRLS', 'gateway_' || r, 'local-' || r)
FROM unnest(ARRAY['owner', 'admin', 'app', 'worker', 'console']) AS r
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'gateway_' || r) \gexec
SELECT 'CREATE DATABASE gateway OWNER gateway_owner'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'gateway') \gexec
REVOKE ALL ON DATABASE gateway FROM PUBLIC;
GRANT CONNECT ON DATABASE gateway TO gateway_admin, gateway_app, gateway_worker, gateway_console;
