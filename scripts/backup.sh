#!/bin/sh
# Резервна копія БД у стиснутому форматі pg_dump (custom).
# Використання:  ./scripts/backup.sh            -> backups/loganalyzer-YYYYmmdd-HHMMSS.dump
set -eu
mkdir -p backups
FILE="backups/loganalyzer-$(date +%Y%m%d-%H%M%S).dump"
docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' > "$FILE"
echo "$FILE"
