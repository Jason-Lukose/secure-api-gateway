-- A route ID is unique within its tenant only. Admins choose IDs in the console
-- now, so one company could otherwise block an ID that another one needs, and
-- learn which IDs others use (T-84).

-- +goose Up
ALTER TABLE routes DROP CONSTRAINT routes_pkey, ADD PRIMARY KEY (tenant_id, id);
