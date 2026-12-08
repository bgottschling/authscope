#!/bin/sh
# Runs once, when Postgres starts with an empty data directory (the official
# image runs /docker-entrypoint-initdb.d). Creates the lab's own role: it owns
# the authscope database and nothing else, and can't create roles or
# databases. The app connects as this role; the superuser stays unused.
#
# The same script sets up the cluster database, the local dev container
# (scripts/dev-lab.sh) and CI, so all three grant the same privileges.
set -e
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
  -v app_password="$APP_DB_PASSWORD" <<'SQL'
CREATE ROLE authscope LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'app_password';
CREATE DATABASE authscope OWNER authscope;
REVOKE ALL ON DATABASE authscope FROM PUBLIC;
GRANT CONNECT ON DATABASE authscope TO authscope;
SQL
