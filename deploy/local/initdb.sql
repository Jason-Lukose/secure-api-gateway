-- Local development only. These passwords protect nothing: the port is on
-- loopback and the data is synthetic. Production roles come from Terraform.
--
-- gateway_owner  owns the tables and runs migrations
-- gateway_admin  used by gatewayctl to change tenants, routes, clients, and keys
-- gateway_app    used by the gateway; read-only and subject to row security
CREATE ROLE gateway_owner LOGIN PASSWORD 'local-owner' NOSUPERUSER NOBYPASSRLS;
CREATE ROLE gateway_admin LOGIN PASSWORD 'local-admin' NOSUPERUSER NOBYPASSRLS;
CREATE ROLE gateway_app   LOGIN PASSWORD 'local-app'   NOSUPERUSER NOBYPASSRLS;
CREATE DATABASE gateway OWNER gateway_owner;
REVOKE ALL ON DATABASE gateway FROM PUBLIC;
GRANT CONNECT ON DATABASE gateway TO gateway_admin, gateway_app;
