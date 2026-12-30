#!/bin/sh
# Creates the roles and the database when the VM's disk is new. The same roles as
# deploy/local/initdb.sql, with real passwords from /run/secrets/roles
# (lines of role=password). A new password comes with a new VM.
set -eu
seen=0
while IFS='=' read -r role password; do
  case "$role" in owner | admin | app | worker | console) ;; *) echo "unknown role" >&2; exit 1 ;; esac
  case "$password" in '' | *[!A-Za-z0-9]*) echo "unexpected characters in a password" >&2; exit 1 ;; esac
  # Through standard input, so the password is in no process list.
  printf "CREATE ROLE gateway_%s LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS;\n" "$role" "$password" |
    psql -qX -v ON_ERROR_STOP=1 -U postgres
  seen=$((seen + 1))
done </run/secrets/roles
[ "$seen" -eq 5 ] || { echo "expected 5 roles, found $seen" >&2; exit 1; }
psql -qX -v ON_ERROR_STOP=1 -U postgres <<'SQL'
CREATE DATABASE gateway OWNER gateway_owner;
REVOKE ALL ON DATABASE gateway FROM PUBLIC;
GRANT CONNECT ON DATABASE gateway TO gateway_admin, gateway_app, gateway_worker, gateway_console;
SQL
