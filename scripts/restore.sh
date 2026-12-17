#!/bin/sh
# Відновлення БД з резервної копії (перезаписує поточні дані).
# Використання:  ./scripts/restore.sh backups/loganalyzer-....dump
set -eu
test -f "$1"
docker compose exec -T db sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists' < "$1"
echo "відновлено з $1"
